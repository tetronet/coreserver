using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace CoreServer;

sealed class LlUdp : BackgroundService
{
    static readonly TimeSpan DisconnectGrace = TimeSpan.FromSeconds(2);
    static readonly TimeSpan Timeout = Config.Heartbeat * 4;
    readonly Lock gate = new();
    readonly Dictionary<IPEndPoint, LlUdpPeer> lines = new();
    Socket socket = null!;

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        var address = Config.LlUdpAddress;
        socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            socket.Blocking = false; // a full UDP send buffer drops a datagram without stalling routing
            if (OperatingSystem.IsWindows())
                socket.IOControl(unchecked((int)0x9800000c), new byte[4], null); // SIO_UDP_CONNRESET
            socket.Bind(new IPEndPoint(address, Config.LlUdpPort));
            Log.Info($"LL-CIoCIL-mini on UDP {socket.LocalEndPoint}, LL-auth {Config.LlAuthMode}");
            return base.StartAsync(cancellationToken);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var maintenance = MaintainAsync(lifetime.Token);
        try
        {
            var batch = LlLinuxBatch.TryCreate(socket);
            Log.Info(batch == null ? "LL UDP: portable socket I/O" : "LL UDP: Linux recvmmsg/sendmmsg");
            if (batch != null)
            {
                await Task.Factory.StartNew(() => RunBatched(batch, stoppingToken),
                    CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                if (!stoppingToken.IsCancellationRequested) Log.Info("LL UDP: falling back to portable socket I/O");
            }
            await RunPortableAsync(stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        finally
        {
            lifetime.Cancel();
            await maintenance;
            lock (gate)
            {
                foreach (var line in lines.Values) Release(line);
                lines.Clear();
                socket.Dispose();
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
            lock (gate)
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
            lock (gate)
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

    async Task MaintainAsync(CancellationToken stopping)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (await timer.WaitForNextTickAsync(stopping))
            {
                lock (gate)
                {
                    long now = Stopwatch.GetTimestamp();
                    foreach (var (endpoint, line) in lines)
                    {
                        if (Expire(endpoint, line, now) || line.Response == null) continue;
                        if (Stopwatch.GetElapsedTime(line.LastPing, now) < Config.Heartbeat) continue;
                        line.LastPing = now;
                        Send(socket, LlPacket.KeepAlive, endpoint);
                    }
                }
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

    void Receive(Span<byte> frame, IPEndPoint endpoint, LlLinuxBatch? batch = null, int slot = 0)
    {
        if (frame.Length > LlPacket.MaxDatagram) return;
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
        if (line?.Response == null) return;
        if (frame.SequenceEqual(LlPacket.KeptAlive))
        {
            line.LastHeard = now;
            return;
        }
        if (LlPacket.TryReadData(frame, out var packet, out int hopsOffset, out int forwardLength))
            Route(line, packet, frame, forwardLength, hopsOffset, batch, slot);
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
        Send(socket, LlPacket.AuthOk, endpoint);
    }

    void Connect(IPEndPoint endpoint, LlUdpPeer? line, string requested, long now)
    {
        if (line is { IsOpen: false } || Config.LlAuthMode == "required" && line?.Login == null) return;
        if (line?.Response is byte[] previous)
        {
            Send(socket, previous, endpoint); // the first ConnectResponse may have been lost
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
            (ushort)Config.LlUdpMtu, (ulong)Timeout.Ticks * 100);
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
        Send(socket, LlPacket.DisconnectResponse, endpoint);
    }

    LlUdpPeer? Add(IPEndPoint endpoint, string? login, long now)
    {
        if (!Registry.TryConnect(endpoint.Address)) return null;
        var line = new LlUdpPeer(socket, endpoint, login, now);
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

    static void Route(LlUdpPeer line, Icsp.TransmitView packet, Span<byte> input, int forwardLength, int hopsOffset,
                      LlLinuxBatch? batch, int slot)
    {
        if (packet.Data.Length > Config.LlUdpMtu || packet.Metadata.Length > Config.LlUdpMtu) return;
        Span<char> receiver = stackalloc char[packet.Destination.Length];
        if (!IcspBridge.ToAddress(packet.Destination, receiver)) return;
        bool stampSource = packet.Source.IsEmpty;
        if (stampSource) packet.Source = line.AddressBytes;
        Span<char> source = stackalloc char[packet.Source.Length];
        if (!IcspBridge.ToAddress(packet.Source, source)) return;
        if (Config.EnforceSourceAddress && !Addresses.HasPrefix(source, line.Address!)) return;
        if (!stampSource && packet.Hops > 0 && Router.IsLocal(receiver) &&
            Router.FindLocal(receiver) is LlUdpPeer destination)
        {
            var frame = input[..forwardLength];
            LlPacket.DecrementHops(frame, hopsOffset, packet.Hops, forwardLength == input.Length);
            if (batch == null) destination.Forward(frame);
            else if (destination.Response != null) batch.Queue(slot, frame.Length, destination.Endpoint);
            return;
        }
        batch?.Flush();
        IcspBridge.FromLl(in packet, receiver, source);
    }

    internal static void Send(Socket socket, ReadOnlySpan<byte> frame, IPEndPoint endpoint)
    {
        try { socket.SendTo(frame, SocketFlags.None, endpoint); }
        catch (SocketException e) { Log.Debug($"LL UDP send to {endpoint} failed: {e.SocketErrorCode}"); }
    }
}

sealed class LlUdpPeer(Socket socket, IPEndPoint endpoint, string? login, long now) : ILocalPeer
{
    readonly Lock sendGate = new();
    volatile bool open = true;
    public bool IsOpen => open;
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
            LlUdp.Send(socket, response, endpoint);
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
            if (Response != null) LlUdp.Send(socket, frame, endpoint);
        }
    }

    public void Send(in Icsp.TransmitView packet, ReadOnlySpan<char> destination, ushort hops)
    {
        if (destination.Length > 255 || packet.Source.Length > 255 || packet.QueryType.Length > 255 ||
            packet.Data.Length > Config.LlUdpMtu || packet.Metadata.Length > Config.LlUdpMtu ||
            !Ascii.IsValid(packet.QueryType) || !Ascii.IsValid(packet.Metadata)) return;
        int length = LlPacket.DataSize(in packet, destination);
        if (length > LlPacket.MaxDatagram) return;
        lock (sendGate)
        {
            if (Response == null) return;
            byte[] buffer = ArrayPool<byte>.Shared.Rent(length);
            try
            {
                var frame = buffer.AsSpan(0, length);
                LlPacket.WriteData(frame, in packet, destination, hops);
                LlUdp.Send(socket, frame, endpoint);
            }
            finally { ArrayPool<byte>.Shared.Return(buffer); }
        }
    }
}
