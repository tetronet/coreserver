using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace CoreServer;

sealed partial class LlUdp : BackgroundService
{
    static readonly TimeSpan DisconnectGrace = TimeSpan.FromSeconds(2);
    static readonly TimeSpan Timeout = Config.Heartbeat * 4;
    readonly ReaderWriterLockSlim gate = new();
    readonly Dictionary<IPEndPoint, LlUdpPeer> lines = new();
    readonly LlDtls? dtls;
    LlWindowsRio? rio;
    Socket socket = null!;

    public LlUdp() { }

    internal LlUdp(bool secure)
    {
        if (secure) dtls = new LlDtls(this);
    }

    internal int PayloadMtu => dtls == null ? Config.LlUdpMtu : Math.Min(Config.LlUdpMtu, LlDtls.MaxFieldBytes);
    internal int FrameMtu => dtls == null ? LlPacket.MaxDatagram : LlDtls.MaxFrameBytes;
    internal bool CanSendFragments(IPEndPoint endpoint) => dtls?.CanSendFragments(endpoint) == true;

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        if (dtls != null)
        {
            dtls.Start();
            try { await base.StartAsync(cancellationToken); }
            catch { dtls.Dispose(); throw; }
            return;
        }
        var address = Config.LlUdpAddress;
        bool registered = OperatingSystem.IsWindows() && Config.LlUdpWindowsRio;
        socket = registered ? LlWindowsRio.Open(address.AddressFamily)
            : new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (!registered) socket.Blocking = false; // a full UDP send buffer drops a datagram without stalling routing
            if (OperatingSystem.IsWindows() && !registered)
                socket.IOControl(unchecked((int)0x9800000c), new byte[4], null); // SIO_UDP_CONNRESET
            if (Config.LlUdpReceiveBufferBytes > 0) socket.ReceiveBufferSize = Config.LlUdpReceiveBufferBytes;
            if (Config.LlUdpSendBufferBytes > 0) socket.SendBufferSize = Config.LlUdpSendBufferBytes;
            socket.Bind(new IPEndPoint(address, Config.LlUdpPort));
            if (registered) rio = new LlWindowsRio(socket, this);
            Log.Info($"LL-CIoCIL-mini on UDP {socket.LocalEndPoint}, LL-auth {Config.LlAuthMode}, " +
                $"SO_RCVBUF={socket.ReceiveBufferSize}, SO_SNDBUF={socket.SendBufferSize}");
            await base.StartAsync(cancellationToken);
        }
        catch
        {
            if (rio != null) rio.Dispose();
            else socket.Dispose();
            throw;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        bool direct = dtls == null && OperatingSystem.IsWindows() && Config.LlUdpWindowsDirect;
        var maintenance = direct || rio != null ? Task.CompletedTask : MaintainAsync(lifetime.Token);
        try
        {
            if (dtls != null)
            {
                try { await dtls.RunAsync(Timeout, stoppingToken); }
                catch (Exception e) when (e is SocketException or ObjectDisposedException)
                {
                    Log.Error($"LL DTLS listener stopped: {e.Message}");
                }
                return;
            }
            if (rio != null)
            {
                Log.Info($"LL UDP: Windows Registered I/O, slots={Config.LlUdpRioSlots} " +
                    $"wait={Config.LlUdpRioWait} spin_us={Config.LlUdpRioSpinUs} " +
                    $"tx_batch={Config.LlUdpRioTxBatch} tx_max_us={Config.LlUdpRioTxMaxUs}");
                try
                {
                    await Task.Factory.StartNew(() => rio.Run(stoppingToken), CancellationToken.None,
                        TaskCreationOptions.LongRunning, TaskScheduler.Default);
                }
                finally { rio.Report(); }
                return;
            }
            if (direct)
            {
                Log.Info("LL UDP: synchronous Windows recvfrom");
                await Task.Factory.StartNew(() => RunDirect(stoppingToken), CancellationToken.None,
                    TaskCreationOptions.LongRunning, TaskScheduler.Default);
                return;
            }
            var batch = LlLinuxBatch.TryCreate(socket, this);
            Log.Info(batch == null ? "LL UDP: portable socket I/O" : "LL UDP: Linux recvmmsg/sendmmsg");
            if (batch != null)
            {
                await Task.Factory.StartNew(() => RunBatched(batch, stoppingToken),
                    CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                batch.Report();
                if (stoppingToken.IsCancellationRequested) return;
                Log.Info("LL UDP: falling back to portable socket I/O");
            }
            if (Config.LlUdpWorkers == 0) await RunPortableAsync(stoppingToken);
            else await RunQueuedAsync(stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        finally
        {
            lifetime.Cancel();
            try { await maintenance; }
            finally
            {
                // The receive loop, its workers and maintenance have all stopped.
                foreach (var line in lines.Values) Release(line);
                lines.Clear();
                if (rio != null) rio.Dispose();
                else if (dtls == null) socket.Dispose();
                gate.Dispose();
                Report();
            }
        }
    }

    async Task RunPortableAsync(CancellationToken stopping)
    {
        byte[] buffer = new byte[ushort.MaxValue];
        EndPoint any = new IPEndPoint(Config.LlUdpAddress.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Any : IPAddress.IPv6Any, 0);
        while (!stopping.IsCancellationRequested)
        {
            var result = await socket.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, any, stopping);
            using (EnterGate())
                Receive(buffer.AsSpan(0, result.ReceivedBytes), (IPEndPoint)result.RemoteEndPoint);
        }
    }

    void RunBatched(LlLinuxBatch batch, CancellationToken stopping)
    {
        while (!stopping.IsCancellationRequested)
        {
            int count = batch.Receive();
            if (count < 0) return;
            if (count == 0)
            {
                socket.Poll(50_000, SelectMode.SelectRead); // bounded idle wait for cancellation
                continue;
            }
            using (EnterGate())
            {
                for (int slot = 0; slot < count; slot++)
                {
                    var frame = batch.Read(slot, out var endpoint);
                    if (endpoint != null) Receive(frame, endpoint, batch, slot);
                }
                batch.Flush();
            }
        }
    }

    internal void Maintain()
    {
        long now = Stopwatch.GetTimestamp();
        foreach (var (endpoint, line) in lines)
        {
            if (Expire(endpoint, line, now) || line.Response == null) continue;
            if (Stopwatch.GetElapsedTime(line.LastPing, now) < Config.Heartbeat) continue;
            line.LastPing = now;
            Send(LlPacket.KeepAlive, endpoint);
        }
    }

    async Task MaintainAsync(CancellationToken stopping)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (await timer.WaitForNextTickAsync(stopping))
            {
                using (EnterGate()) Maintain();
            }
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested) { }
    }

    // On the receive path as well as on the timer, so expired authorization cannot admit a new Connect.
    bool Expire(IPEndPoint endpoint, LlUdpPeer line, long now, LlLinuxBatch? batch = null)
    {
        if (Stopwatch.GetElapsedTime(line.LastHeard, now) < (line.IsOpen ? Timeout : DisconnectGrace)) return false;
        batch?.Flush();
        Remove(endpoint, line);
        return true;
    }

    internal void Receive(Span<byte> frame, IPEndPoint endpoint, LlLinuxBatch? batch = null, int slot = 0)
    {
        if (Config.LlUdpDiagnostics && LlPacket.IsData(frame)) Interlocked.Increment(ref dataRead);
        if (frame.Length > FrameMtu) return;
        long now = Stopwatch.GetTimestamp();
        if (lines.TryGetValue(endpoint, out var line) && Expire(endpoint, line, now, batch)) line = null;

        if (frame.StartsWith(LlPacket.Auth))
        {
            batch?.Flush();
            try
            {
                if (Config.LlAuthMode != "off") Authenticate(frame, endpoint, line, now);
            }
            finally { frame.Clear(); }
            return;
        }
        if (frame.StartsWith(LlPacket.Connect))
        {
            batch?.Flush();
            var requested = LlPacket.ReadConnect(frame);
            if (requested != null) Connect(endpoint, line, requested, now);
            return;
        }
        if (frame.SequenceEqual(LlPacket.Disconnect))
        {
            batch?.Flush();
            Disconnect(endpoint, line, now);
            return;
        }
        if (line?.Response == null)
        {
            if (LlPacket.IsData(frame)) rio?.Stats?.Reject(LlRioStats.Drop.Line);
            return;
        }
        if (frame.SequenceEqual(LlPacket.KeptAlive))
        {
            line.LastHeard = now;
            return;
        }
        if (LlPacket.TryReadData(frame, out var packet, out int hopsOffset, out int forwardLength, out bool crcError))
            Route(line, packet, frame, forwardLength, hopsOffset, batch, slot);
        else if (LlPacket.IsData(frame))
            rio?.Stats?.Reject(crcError ? LlRioStats.Drop.Crc : LlRioStats.Drop.Format);
    }

    internal void ReceiveSecure(Span<byte> frame, IPEndPoint endpoint)
    {
        using (EnterGate()) Receive(frame, endpoint);
    }

    internal void CloseSecure(IPEndPoint endpoint)
    {
        using (EnterGate())
            if (lines.TryGetValue(endpoint, out var line)) Remove(endpoint, line);
    }

    void Authenticate(ReadOnlySpan<byte> frame, IPEndPoint endpoint, LlUdpPeer? line, long now)
    {
        var login = LlPacket.ReadAuth(frame);
        if (login == null) return;
        if (line is { IsOpen: true })
        {
            if (line.Login != login) return; // no identity changes on a live endpoint
            if (line.Response == null) line.LastHeard = now;
        }
        else
        {
            if (line != null) Remove(endpoint, line);
            if (Add(endpoint, login, now) == null) return;
        }
        Send(LlPacket.AuthOk, endpoint);
    }

    void Connect(IPEndPoint endpoint, LlUdpPeer? line, string requested, long now)
    {
        if (line is { IsOpen: false } || Config.LlAuthMode == "required" && line?.Login == null) return;
        if (line?.Response is byte[] previous)
        {
            Send(previous, endpoint); // the first ConnectResponse may have been lost
            return;
        }

        bool anonymous = line == null;
        line ??= Add(endpoint, null, now);
        if (line == null) return;
        string? address = null;
        if (!requested.Contains('*') && Addresses.Parse(requested) is { } blocks && Addresses.IsSlave(blocks)
            && Registry.TryClaim(line, requested, reserve: true))
            address = requested;
        address ??= Registry.TryAllocate(line);
        if (address == null)
        {
            if (anonymous) Remove(endpoint, line);
            return;
        }
        line.LastPing = line.LastHeard = now;
        var response = LlPacket.ConnectResponse(address == requested ? null : address,
            (ushort)PayloadMtu, (ulong)Timeout.Ticks * 100);
        line.Connect(response);
    }

    void Disconnect(IPEndPoint endpoint, LlUdpPeer? line, long now)
    {
        if (Config.LlAuthMode == "required" && line == null) return;
        if (line is { IsOpen: true })
        {
            if (Config.LlAuthMode == "off")
                Remove(endpoint, line);
            else
            {
                line.Close();
                Registry.Release(line);
                line.LastHeard = now; // retain the endpoint briefly for retransmitted Disconnects
            }
        }
        Send(LlPacket.DisconnectResponse, endpoint);
    }

    LlUdpPeer? Add(IPEndPoint endpoint, string? login, long now)
    {
        if (!Registry.TryConnect(endpoint.Address)) return null;
        var line = new LlUdpPeer(this, endpoint, login, now);
        lines.Add(endpoint, line);
        return line;
    }

    void Remove(IPEndPoint endpoint, LlUdpPeer line)
    {
        Release(line);
        lines.Remove(endpoint);
    }

    static void Release(LlUdpPeer line)
    {
        line.Close();
        Registry.Release(line);
        Registry.Disconnect(line.Endpoint.Address);
    }

    void Route(LlUdpPeer line, Icsp.TransmitView packet, Span<byte> input, int forwardLength, int hopsOffset,
               LlLinuxBatch? batch, int slot)
    {
        if (packet.Data.Length > PayloadMtu || packet.Metadata.Length > PayloadMtu)
        {
            rio?.Stats?.Reject(LlRioStats.Drop.Mtu);
            return;
        }
        Span<char> receiver = stackalloc char[packet.Destination.Length];
        if (!IcspBridge.ToAddress(packet.Destination, receiver))
        {
            rio?.Stats?.Reject(LlRioStats.Drop.Address);
            return;
        }
        bool stampSource = packet.Source.IsEmpty;
        if (stampSource) packet.Source = line.AddressBytes;
        Span<char> source = stackalloc char[packet.Source.Length];
        if (!IcspBridge.ToAddress(packet.Source, source))
        {
            rio?.Stats?.Reject(LlRioStats.Drop.Address);
            return;
        }
        if (Config.EnforceSourceAddress && !Addresses.HasPrefix(source, line.Address!))
        {
            rio?.Stats?.Reject(LlRioStats.Drop.Address);
            return;
        }
        if (!stampSource && packet.Hops > 0 && Router.IsLocal(receiver) &&
            Router.FindLocal(receiver) is LlUdpPeer destination)
        {
            if (destination.Owner != this && (packet.Data.Length > destination.Owner.PayloadMtu ||
                packet.Metadata.Length > destination.Owner.PayloadMtu)) return;
            var frame = input[..forwardLength];
            LlPacket.DecrementHops(frame, hopsOffset, packet.Hops, forwardLength == input.Length);
            if (Config.LlUdpDiagnostics) Interlocked.Increment(ref localFrames);
            if (destination.Owner != this)
            {
                // The destination's listener owns the transport, including DTLS sealing if enabled.
                batch?.Flush();
                destination.Forward(frame);
            }
            else if (rio != null)
            {
                if (destination.Response != null) rio.Forward(frame.Length, destination.SendAddress);
                else rio.Stats?.Reject(LlRioStats.Drop.Line);
            }
            else if (batch == null) destination.Forward(frame);
            else if (destination.Response != null) batch.Queue(slot, frame.Length, destination.Endpoint);
            return;
        }
        batch?.Flush();
        if (packet.Hops == 0) rio?.Stats?.Reject(LlRioStats.Drop.Ttl);
        IcspBridge.FromLl(in packet, receiver, source);
    }

    internal bool Send(ReadOnlySpan<byte> frame, IPEndPoint endpoint) =>
        dtls == null ? Send(frame, endpoint.Serialize()) : dtls.TrySend(frame, endpoint);

    internal bool SendToPeer(ReadOnlySpan<byte> frame, LlUdpPeer peer) =>
        dtls == null ? Send(frame, peer.SendAddress) : dtls.TrySend(frame, peer.Endpoint);

    internal bool Send(ReadOnlySpan<byte> frame, SocketAddress endpoint)
    {
        if (rio != null) return rio.SendCopy(frame, endpoint);
        try { return socket.SendTo(frame, SocketFlags.None, endpoint) == frame.Length; }
        catch (SocketException e)
        {
            SendErrors.AddOrUpdate(e.SocketErrorCode, 1, static (_, n) => n + 1);
            return false;
        }
    }
}

sealed class LlUdpPeer(LlUdp owner, IPEndPoint endpoint, string? login, long now) : ILocalPeer
{
    readonly Lock sendGate = new();
    internal readonly SocketAddress SendAddress = endpoint.Serialize();
    volatile bool open = true;
    public bool IsOpen => open;
    internal LlUdp Owner => owner;
    public IPEndPoint Endpoint => endpoint;
    public string? Address { get; private set; }
    public byte[] AddressBytes { get; private set; } = [];
    public int Slot { get; private set; }
    public string? Login { get; private set; } = login;
    public byte[]? Response { get; private set; }
    public long LastHeard = now;
    public long LastPing = now;

    public void SetAddress(string address, int slot)
    {
        AddressBytes = Encoding.ASCII.GetBytes(address);
        Address = address;
        Slot = slot;
    }

    public void Connect(byte[] response)
    {
        lock (sendGate)
        {
            owner.SendToPeer(response, this);
            Response = response;
        }
    }

    public void Close()
    {
        lock (sendGate)
        {
            open = false;
            Login = null;
            Response = null;
        }
    }

    // SendTo consumes the span synchronously before the receive loop can reuse its buffer.
    public void Forward(ReadOnlySpan<byte> frame)
    {
        lock (sendGate)
        {
            if (Response != null && owner.SendToPeer(frame, this) && Config.LlUdpDiagnostics)
                Interlocked.Increment(ref owner.LocalSent);
        }
    }

    public void Send(in Icsp.TransmitView packet, ReadOnlySpan<char> destination, ushort hops, bool fromRawws = false)
    {
        lock (sendGate)
        {
            if (Response == null) return;
            bool fragment = fromRawws && owner.CanSendFragments(Endpoint);
            int fieldMtu = fragment ? Math.Min(Config.LlUdpMtu, LlDtls.MaxFragmentedFieldBytes) : owner.PayloadMtu;
            if (destination.Length > 255 || packet.Source.Length > 255 || packet.QueryType.Length > 255 ||
                packet.Data.Length > fieldMtu || packet.Metadata.Length > fieldMtu ||
                !Ascii.IsValid(packet.QueryType) || !Ascii.IsValid(packet.Metadata)) return;
            int length = LlPacket.DataSize(in packet, destination);
            if (length > (fragment ? LlPacket.MaxDatagram : owner.FrameMtu)) return;
            byte[] buffer = ArrayPool<byte>.Shared.Rent(length);
            try
            {
                var frame = buffer.AsSpan(0, length);
                LlPacket.WriteData(frame, in packet, destination, hops);
                owner.SendToPeer(frame, this);
            }
            finally { ArrayPool<byte>.Shared.Return(buffer); }
        }
    }
}
