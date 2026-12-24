using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace CoreServer;

// Winsock registered I/O. One consumer owns receive completions and line state.
// The request queue is shared with sends from other transports, under postGate.
sealed unsafe partial class LlWindowsRio : IDisposable
{
    readonly int Slots = Config.LlUdpRioSlots;
    const int Extra = 64, AddressOffset = 65536, Stride = AddressOffset + 4096;
    const uint Defer = 2, Commit = 8;
    const int Batch = 64;

    [StructLayout(LayoutKind.Sequential)]
    struct Buffer { public nint Id; public int Offset, Length; }

    [StructLayout(LayoutKind.Sequential)]
    struct Result { public int Status, Bytes; public ulong SocketContext, Slot; }

    // RIO_EXTENSION_FUNCTION_TABLE from MSWSock.h (Windows x64).
    [StructLayout(LayoutKind.Sequential)]
    struct Extensions
    {
        public uint Size;
        public nint Receive;
        public delegate* unmanaged[Stdcall]<nint, Buffer*, int, nint, Buffer*, nint, nint, uint, nint, int> ReceiveEx;
        public nint Send;
        public delegate* unmanaged[Stdcall]<nint, Buffer*, int, nint, Buffer*, nint, nint, uint, nint, int> SendEx;
        public delegate* unmanaged[Stdcall]<nint, void> CloseCQ;
        public delegate* unmanaged[Stdcall]<int, nint, nint> CreateCQ;
        public delegate* unmanaged[Stdcall]<nint, int, int, int, int, nint, nint, nint, nint> CreateRQ;
        public delegate* unmanaged[Stdcall]<nint, Result*, int, int> Dequeue;
        public delegate* unmanaged[Stdcall]<nint, void> Deregister;
        public delegate* unmanaged[Stdcall]<nint, int> Notify;
        public delegate* unmanaged[Stdcall]<byte*, int, nint> Register;
        public nint ResizeCQ, ResizeRQ;
    }

    [LibraryImport("ws2_32.dll", EntryPoint = "WSASocketW", SetLastError = true)]
    private static partial nint CreateSocket(int family, int type, int protocol, nint info, int group, uint flags);

    [LibraryImport("ws2_32.dll", SetLastError = true)]
    private static partial int WSAIoctl(nint socket, uint code, Guid* guid, int size, Extensions* table,
        int length, out int written, nint overlapped, nint callback);

    [LibraryImport("ws2_32.dll")]
    private static partial int WSAGetLastError();

    public static Socket Open(AddressFamily family)
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("LL UDP Registered I/O requires Windows x64");
        _ = Socket.OSSupportsIPv4; // initialize Winsock
        const uint registered = 0x100, noInherit = 0x80, overlapped = 1;
        nint fd = CreateSocket((int)family, (int)SocketType.Dgram, (int)ProtocolType.Udp, 0, 0,
            registered | noInherit | overlapped);
        if (fd == -1) throw new SocketException(Marshal.GetLastPInvokeError());
        return new Socket(new SafeSocketHandle(fd, ownsHandle: true));
    }

    readonly LlUdp owner;
    readonly Socket socket;
    readonly Lock postGate = new();
    readonly byte[] storage;
    readonly nint[] ids;
    readonly Stack<int> free = new(Extra);
    readonly Extensions api;
    readonly nint rx, tx, requests;
    int outstandingRx, outstandingTx, current;
    bool forwarded, disposed, deferredRx;
    int queuedTx;
    long oldestTx;
    readonly int limit = Config.LlUdpRioTxBatch;
    readonly long maxAge = Math.Max(1, Config.LlUdpRioTxMaxUs * Stopwatch.Frequency / 1_000_000);
    readonly long spin = Config.LlUdpRioSpinUs * Stopwatch.Frequency / 1_000_000;
    readonly bool yieldOnIdle = Config.LlUdpRioWait == "yield";
    internal readonly LlRioStats? Stats = Config.LlUdpDiagnostics ? new(Config.LlUdpRioSlots) : null;

    // RIO_NOTIFICATION_COMPLETION contains a union large enough for IOCP.
    [StructLayout(LayoutKind.Sequential)]
    struct Notification { public int Type; public nint Handle, Reset, Reserved; }
    AutoResetEvent? readable, writable;
    bool rxArmed, txArmed;

    nint CreateQueue(int size, ref AutoResetEvent? signal)
    {
        if (Config.LlUdpRioWait != "event") return api.CreateCQ(size, 0);
        signal = new AutoResetEvent(false);
        Notification note = new() { Type = 1, Handle = signal.SafeWaitHandle.DangerousGetHandle() };
        return api.CreateCQ(size, (nint)(&note));
    }

    void Arm(nint queue, ref bool armed)
    {
        if (armed) return;
        int error = api.Notify(queue);
        if (error != 0) throw new SocketException(error);
        armed = true;
    }

    void Idle(WaitHandle[]? handles, long active, long next)
    {
        long now = Stopwatch.GetTimestamp();
        if (handles != null && now - active >= spin)
        {
            // Arm both queues even when no send is pending: another transport can
            // post a copy while we sleep. A timeout does not cancel a notification.
            Arm(rx, ref rxArmed);
            Arm(tx, ref txArmed);
            int ms = (int)Math.Clamp(Math.Ceiling((next - now) * 1000d / Stopwatch.Frequency), 0, 1000);
            switch (WaitHandle.WaitAny(handles, ms))
            {
                case 0: rxArmed = false; break;
                case 1: txArmed = false; break;
            }
        }
        else if (now - active > Stopwatch.Frequency / 100) Thread.Sleep(1);
        else if (yieldOnIdle && now - active >= spin) Thread.Yield();
    }

    public LlWindowsRio(Socket socket, LlUdp owner)
    {
        storage = GC.AllocateArray<byte>((Slots + Extra) * Stride, pinned: true);
        ids = new nint[Slots + Extra];
        this.socket = socket;
        this.owner = owner;
        nint fd = socket.SafeHandle.DangerousGetHandle();
        Guid guid = new("8509e081-96dd-4005-b165-9e2ee8c79e3f");
        Extensions table = default;
        if (WSAIoctl(fd, 0xc8000024, &guid, sizeof(Guid), &table, sizeof(Extensions), out int written, 0, 0) != 0)
            throw new SocketException(Marshal.GetLastPInvokeError());
        if (written < sizeof(Extensions)) throw new IOException("Incomplete Winsock RIO function table");
        api = table;
        try
        {
            rx = CreateQueue(Slots, ref readable);
            if (rx == 0) throw new SocketException(WSAGetLastError());
            tx = CreateQueue(Slots + Extra, ref writable);
            if (tx == 0) throw new SocketException(WSAGetLastError());
            requests = api.CreateRQ(fd, Slots, 1, Slots + Extra, 1, rx, tx, 0);
            if (requests == 0) throw new SocketException(WSAGetLastError());
            fixed (byte* p = storage)
            for (int i = 0; i < ids.Length; i++)
            {
                nint id = api.Register(p + i * Stride, Stride);
                if ((nuint)id == uint.MaxValue) throw new SocketException(WSAGetLastError());
                ids[i] = id;
                if (i < Slots) Post(i, ushort.MaxValue, false, i + 1 < Slots && i % Batch != Batch - 1);
                else free.Push(i);
            }
        }
        catch { Dispose(); throw; }
    }

    void Post(int slot, int length, bool send, bool defer)
    {
        Buffer data = new() { Id = ids[slot], Length = length };
        Buffer address = new() { Id = ids[slot], Offset = AddressOffset, Length = 128 };
        var submit = send ? api.SendEx : api.ReceiveEx;
        if (send && defer && limit != 0 && (queuedTx + 1 >= limit || outstandingRx <= Batch ||
            queuedTx != 0 && Stopwatch.GetTimestamp() - oldestTx >= maxAge)) defer = false;
        long started = send && !defer && Stats != null ? Stopwatch.GetTimestamp() : 0;
        if (submit(requests, &data, 1, 0, &address, 0, 0, defer ? Defer : 0, slot) == 0)
        {
            int error = WSAGetLastError();
            Stats?.Reject(send ? LlRioStats.Drop.TxPost : LlRioStats.Drop.RxPost);
            throw new SocketException(error);
        }
        if (send)
        {
            outstandingTx++;
            Stats?.Posted(outstandingTx);
            if (defer)
            {
                if (queuedTx++ == 0 && limit != 0) oldestTx = Stopwatch.GetTimestamp();
            }
            else
            {
                // A non-deferred SendCopy also commits all previous deferred forwards.
                Stats?.Committed(queuedTx + 1, started);
                queuedTx = 0;
            }
        }
        else
        {
            deferredRx = defer;
            outstandingRx++;
            Stats?.Reposted(slot);
        }
    }

    void Flush(bool force)
    {
        if (queuedTx > 0 && (force || limit == 0 || outstandingRx <= Batch ||
            Stopwatch.GetTimestamp() - oldestTx >= maxAge))
        {
            long started = Stats != null ? Stopwatch.GetTimestamp() : 0;
            if (api.SendEx(requests, null, 0, 0, null, 0, 0, Commit, 0) == 0)
            {
                int error = WSAGetLastError();
                Stats?.Reject(LlRioStats.Drop.TxPost);
                throw new SocketException(error);
            }
            Stats?.Committed(queuedTx, started);
            queuedTx = 0;
        }
        if (deferredRx && api.ReceiveEx(requests, null, 0, 0, null, 0, 0, Commit, 0) == 0)
        {
            int error = WSAGetLastError();
            Stats?.Reject(LlRioStats.Drop.RxPost);
            throw new SocketException(error);
        }
        deferredRx = false;
    }

    void Destination(int slot, SocketAddress address) =>
        address.Buffer.Span[..address.Size].CopyTo(storage.AsSpan(slot * Stride + AddressOffset, 128));

    public void Forward(int length, SocketAddress address)
    {
        lock (postGate)
        {
            Destination(current, address);
            try
            {
                Post(current, length, true, true);
                forwarded = true;
            }
            catch (SocketException e) { Error(e.SocketErrorCode); }
        }
    }

    // Control responses and bridge traffic cannot borrow a caller's temporary span.
    public bool SendCopy(ReadOnlySpan<byte> frame, SocketAddress address)
    {
        lock (postGate)
        {
            if (disposed || !free.TryPop(out int slot))
            {
                Stats?.Reject(LlRioStats.Drop.NoSlot);
                Error(SocketError.NoBufferSpaceAvailable);
                return false;
            }
            frame.CopyTo(storage.AsSpan(slot * Stride, frame.Length));
            Destination(slot, address);
            try { Post(slot, frame.Length, true, false); return true; }
            catch (SocketException e) { free.Push(slot); Error(e.SocketErrorCode); return false; }
        }
    }

    void Error(SocketError code) => owner.SendErrors.AddOrUpdate(code, 1, static (_, n) => n + 1);

    int Take(nint queue, Result* results, ref int pending)
    {
        int count = api.Dequeue(queue, results, Batch);
        if ((uint)count > Batch) throw new IOException("Corrupt RIO completion queue");
        pending -= count;
        Stats?.Dequeued(queue == tx, count, Batch, pending);
        return count;
    }

    // Repost an in-place forward only after Winsock has released the send buffer.
    void CompleteSends(bool drain)
    {
        Result* results = stackalloc Result[Batch];
        lock (postGate)
        {
            Flush(drain);
            long started = drain ? Stopwatch.GetTimestamp() : 0;
            while (outstandingTx > queuedTx)
            {
                int count = Take(tx, results, ref outstandingTx);
                for (int i = 0; i < count; i++)
                {
                    int slot = checked((int)results[i].Slot);
                    if (results[i].Status != 0)
                    {
                        Stats?.Reject(LlRioStats.Drop.TxStatus);
                        Error((SocketError)results[i].Status);
                    }
                    else if (slot < Slots && Config.LlUdpDiagnostics) owner.LocalSent++;
                    if (slot < Slots) Post(slot, ushort.MaxValue, false, i + 1 < count);
                    else free.Push(slot);
                }
                if (!drain) break;
                if (count == 0)
                {
                    if (Stopwatch.GetElapsedTime(started).TotalSeconds > 1)
                        throw new IOException("RIO send completion timed out");
                    Thread.Yield();
                }
            }
            Flush(drain);
        }
    }

    public void Run(CancellationToken token)
    {
        var address = new SocketAddress(socket.AddressFamily);
        var previous = new SocketAddress(socket.AddressFamily);
        var template = new IPEndPoint(Config.LlUdpAddress, 0);
        IPEndPoint? remote = null;
        Result* results = stackalloc Result[Batch];
        WaitHandle[]? handles = readable == null ? null : [readable, writable!, token.WaitHandle];
        long active = Stopwatch.GetTimestamp(), next = active + Stopwatch.Frequency;
        while (!token.IsCancellationRequested)
        {
            long now = Stopwatch.GetTimestamp();
            if (now >= next)
            {
                CompleteSends(true);
                Report();
                owner.Maintain();
                next = now + Stopwatch.Frequency;
            }
            CompleteSends(false);
            int count = Take(rx, results, ref outstandingRx);
            if (count == 0)
            {
                if (limit != 0 && Volatile.Read(ref queuedTx) != 0)
                    lock (postGate) Flush(true);
                Idle(handles, active, next);
                continue;
            }
            active = Stopwatch.GetTimestamp();
            for (int i = 0; i < count; i++)
            {
                current = checked((int)results[i].Slot);
                Stats?.Acquired(current, active);
                forwarded = false;
                if (results[i].Status == 0 && (uint)results[i].Bytes <= LlPacket.MaxDatagram)
                {
                    int offset = current * Stride;
                    storage.AsSpan(offset + AddressOffset, address.Size).CopyTo(address.Buffer.Span);
                    if (remote == null || !address.Equals(previous))
                    {
                        remote = (IPEndPoint)template.Create(address);
                        address.Buffer.CopyTo(previous.Buffer);
                    }
                    var frame = storage.AsSpan(offset, results[i].Bytes);
                    if (!LlPacket.IsData(frame)) CompleteSends(true);
                    owner.Receive(frame, remote);
                }
                else Stats?.Reject(results[i].Status != 0 ? LlRioStats.Drop.RxStatus : LlRioStats.Drop.Oversize);
                if (!forwarded)
                    lock (postGate) Post(current, ushort.MaxValue, false, i + 1 < count);
            }
        }
        CompleteSends(true);
    }

    internal void Report()
    {
        if (Stats == null) return;
        string line;
        lock (postGate) line = Stats.Snapshot(outstandingRx, outstandingTx);
        Log.Info(line);
    }

    public void Dispose()
    {
        lock (postGate)
        {
            if (disposed) return;
            disposed = true;
            socket.Dispose();
            // Closing the socket cancels outstanding receives. Never deregister memory
            // until every corresponding completion has been removed.
            Result* results = stackalloc Result[Batch];
            long start = Stopwatch.GetTimestamp();
            while (outstandingRx != 0 || outstandingTx != 0)
            {
                if (outstandingRx != 0) Take(rx, results, ref outstandingRx);
                if (outstandingTx != 0) Take(tx, results, ref outstandingTx);
                if (Stopwatch.GetElapsedTime(start).TotalSeconds > 2)
                {
                    GCHandle.Alloc(storage, GCHandleType.Pinned);
                    throw new IOException("RIO cancellation timed out. Buffers retained for safety.");
                }
            }
            if (rx != 0) api.CloseCQ(rx);
            if (tx != 0) api.CloseCQ(tx);
            readable?.Dispose();
            writable?.Dispose();
            foreach (nint id in ids) if (id != 0) api.Deregister(id);
            GC.KeepAlive(storage);
        }
    }
}
