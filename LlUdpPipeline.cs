using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;

namespace CoreServer;

sealed partial class LlUdp
{
    const int QueueSize = 64;
    internal readonly ConcurrentDictionary<SocketError, long> SendErrors = new();
    internal long LocalSent;
    long dataRead, localFrames, gateWait, gateHeld, gateEntries, full;
    int peak;

    internal void Report()
    {
        if (Config.LlUdpDiagnostics)
            Log.Info($"LL UDP data={dataRead} local={localFrames} sent={LocalSent} " +
                $"gate entries={gateEntries} wait_ms={gateWait * 1000d / Stopwatch.Frequency:F3} " +
                $"held_ms={gateHeld * 1000d / Stopwatch.Frequency:F3}");
        if (Config.LlUdpWorkers > 0 && (Config.LlUdpDiagnostics || full != 0))
            Log.Info($"LL UDP queue peak={peak}/{QueueSize} full_waits={full}");
        foreach (var error in SendErrors)
            Log.Info($"LL UDP SendTo {error.Key}={error.Value}");
    }

    GateScope EnterGate(bool read = false) => new(this, read);

    readonly ref struct GateScope
    {
        readonly LlUdp owner;
        readonly bool read;
        readonly long entered;

        public GateScope(LlUdp owner, bool read)
        {
            this.owner = owner;
            this.read = read;
            long start = Config.LlUdpDiagnostics ? Stopwatch.GetTimestamp() : 0;
            if (read) owner.gate.EnterReadLock();
            else owner.gate.EnterWriteLock();
            if (Config.LlUdpDiagnostics)
            {
                entered = Stopwatch.GetTimestamp();
                Interlocked.Add(ref owner.gateWait, entered - start);
                Interlocked.Increment(ref owner.gateEntries);
            }
        }

        public void Dispose()
        {
            if (Config.LlUdpDiagnostics)
                Interlocked.Add(ref owner.gateHeld, Stopwatch.GetTimestamp() - entered);
            if (read) owner.gate.ExitReadLock();
            else owner.gate.ExitWriteLock();
        }
    }

    sealed class Datagram
    {
        public readonly byte[] Bytes = new byte[ushort.MaxValue];
        public readonly SocketAddress Address = new(Config.LlUdpAddress.AddressFamily);
        public ValueTask<int> Pending;
        public IPEndPoint Remote = null!;
        public int Length;
        public Span<byte> Frame => Bytes.AsSpan(0, Length);
    }

    // Only data frames run concurrently. A writer owns all line mutations, including expiry.
    void ProcessData(Datagram item)
    {
        using (EnterGate(read: true))
        {
            if (!lines.TryGetValue(item.Remote, out var line) || line.Response == null) return;
            if (Stopwatch.GetElapsedTime(line.LastHeard) < Timeout)
            {
                var frame = item.Frame;
                if (frame.Length <= LlPacket.MaxDatagram &&
                    LlPacket.TryReadData(frame, out var packet, out int offset, out int length))
                    Route(line, packet, frame, length, offset, null, 0);
                return;
            }
        }
        using (EnterGate())
            if (lines.TryGetValue(item.Remote, out var expired))
                Expire(item.Remote, expired, Stopwatch.GetTimestamp());
    }

    readonly record struct Work(Datagram? Item, TaskCompletionSource? Barrier);

    async Task RunQueuedAsync(CancellationToken stopping)
    {
        int count = Config.LlUdpWorkers;
        Log.Info($"LL UDP pending receives={Config.LlUdpReceives}, workers={count}, queue/worker={QueueSize}");
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        var token = lifetime.Token;
        int poolSize = count * (QueueSize + 1);
        var free = Channel.CreateBounded<Datagram>(poolSize);
        for (int i = 0; i < poolSize; i++) free.Writer.TryWrite(new Datagram());
        var queues = new Channel<Work>[count];
        var workers = new Task[count];
        var ring = new Datagram?[Config.LlUdpReceives];

        async Task Consume(ChannelReader<Work> reader)
        {
            try
            {
                await foreach (var work in reader.ReadAllAsync())
                {
                    if (work.Item is not { } item)
                    {
                        work.Barrier!.SetResult();
                        continue;
                    }
                    try { if (!token.IsCancellationRequested) ProcessData(item); }
                    finally { free.Writer.TryWrite(item); }
                }
            }
            catch
            {
                lifetime.Cancel();
                throw;
            }
        }

        var template = new IPEndPoint(Config.LlUdpAddress, 0);
        IPEndPoint? previous = null;
        var previousAddress = new SocketAddress(template.AddressFamily);

        void Post(Datagram item) =>
            item.Pending = socket.ReceiveFromAsync(item.Bytes.AsMemory(), SocketFlags.None, item.Address, token);

        try
        {
            for (int i = 0; i < count; i++)
            {
                queues[i] = Channel.CreateBounded<Work>(new BoundedChannelOptions(QueueSize)
                    { SingleReader = true, SingleWriter = true });
                workers[i] = Consume(queues[i].Reader);
            }
            for (int i = 0; i < ring.Length; i++) Post(ring[i] = new Datagram());

            // A single issuer consumes completions in submission order, even when a later
            // I/O completes first. UDP itself still offers no ordering guarantee.
            for (int index = 0; !token.IsCancellationRequested; index = (index + 1) % ring.Length)
            {
                var item = ring[index]!;
                var pending = item.Pending;
                item.Pending = default;
                item.Length = await pending;
                // The socket rewrites Address on reuse. Only immutable endpoint snapshots
                // may cross the queue or become dictionary keys.
                if (previous == null || !item.Address.Equals(previousAddress))
                {
                    previous = (IPEndPoint)template.Create(item.Address);
                    previousAddress.Size = item.Address.Size;
                    item.Address.Buffer.Span[..item.Address.Size].CopyTo(previousAddress.Buffer.Span);
                }
                item.Remote = previous;
                if (!LlPacket.IsData(item.Frame))
                {
                    // A reconnect can replace either end of a route. Retire earlier sends
                    // on every shard before changing the endpoint-to-session mapping.
                    if (item.Frame.StartsWith(LlPacket.Auth) || item.Frame.StartsWith(LlPacket.Connect) ||
                        item.Frame.SequenceEqual(LlPacket.Disconnect) || item.Frame.SequenceEqual(LlPacket.KeptAlive))
                    {
                        foreach (var queue in queues)
                        {
                            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                            await queue.Writer.WriteAsync(new Work(null, done), token);
                            await done.Task.WaitAsync(token);
                        }
                    }
                    using (EnterGate()) Receive(item.Frame, item.Remote);
                    Post(item);
                    continue;
                }

                if (Config.LlUdpDiagnostics) Interlocked.Increment(ref dataRead);
                var target = queues[(uint)item.Remote.GetHashCode() % count];
                var work = new Work(item, null);
                if (!target.Writer.TryWrite(work))
                {
                    full++;
                    peak = QueueSize;
                    await target.Writer.WriteAsync(work, token);
                }
                else if (Config.LlUdpDiagnostics)
                    peak = Math.Max(peak, target.Reader.Count);
                ring[index] = null; // the worker owns item until it returns it to free
                Post(ring[index] = await free.Reader.ReadAsync(token));
            }
        }
        finally
        {
            lifetime.Cancel();
            foreach (var queue in queues) queue?.Writer.TryComplete();
            foreach (var item in ring)
            {
                if (item == null) continue;
                try { await item.Pending; }
                catch (OperationCanceledException) { }
                catch (SocketException e) { Log.Info($"LL UDP pending receive: {e.SocketErrorCode}"); }
            }
            await Task.WhenAll(workers.OfType<Task>());
        }
    }
}
