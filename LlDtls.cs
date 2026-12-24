using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using SharpDTLS;
using SharpDTLS.UDP;

namespace CoreServer;

sealed class LlDtls : IServerTransport, IDisposable
{
    public const int MaxFrameBytes = 16 * 1024;
    // A single field can use the record budget minus room for the LL header.
    // The whole frame still has to fit when both Data and Metadata are present.
    public const int MaxFieldBytes = MaxFrameBytes - 1024;
    public const int MaxFragmentedFieldBytes = 60_000;
    const string FragmentProtocol = "ll-ciocil-mini-frag-s2c/1";
    const int FragmentHeaderBytes = 16;
    const int FragmentDataBytes = 1152;
    const int FragmentRecordBytes = FragmentHeaderBytes + FragmentDataBytes;
    const int QueueSize = 256;
    static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(10);

    readonly LlUdp owner;
    readonly DtlsServer server;
    readonly Lock lifecycle = new();
    readonly ConcurrentDictionary<TlsConnectionBase, long> handshakes = new();
    readonly ConcurrentDictionary<IPEndPoint, Session> sessions = new();
    readonly Channel<Outgoing> outgoing = Channel.CreateBounded<Outgoing>(QueueSize);
    Socket? socket;
    bool disposed;

    public event DatagramHandler? OnDataReceived;

    public LlDtls(LlUdp owner)
    {
        this.owner = owner;
        server = new DtlsServer(this, credentials: null)
        {
            Crypto = new NetTlsCrypto(),
            MinimumVersion = DtlsVersion.Dtls13,
            MaximumVersion = DtlsVersion.Dtls13,
            CipherSuites = [0x1301], // TLS_AES_128_GCM_SHA256
            ApplicationProtocols = [FragmentProtocol],
            ExternalPskResolver = ResolvePsk,
            MaxEarlyDataSize = 0,
            TicketKeys = null,
            RequireCookie = true,
            UseConnectionIds = false,
            MaxConnections = Config.MaxClients,
            MaxConnectionsPerAddress = Config.MaxClientsPerIp,
        };
        server.ConnectionCreated += OnConnectionCreated;
        server.HandshakeFinished += OnHandshakeFinished;
        server.ApplicationDataReceived += OnApplicationData;
        server.ConnectionClosed += OnConnectionClosed;
    }

    static TlsExternalPsk? ResolvePsk(byte[] identity) =>
        identity.Length is >= 1 and <= 128 && Ascii.IsValid(identity) &&
        Config.LlDtlsPsks.TryGetValue(Encoding.ASCII.GetString(identity), out var key)
            ? new TlsExternalPsk(identity, key)
            : null;

    public void Start()
    {
        var endpoint = new IPEndPoint(Config.LlUdpAddress, Config.LlDtlsPort);
        var listener = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp) { Blocking = false };
        try
        {
            if (OperatingSystem.IsWindows())
                listener.IOControl(unchecked((int)0x9800000c), new byte[4], null); // SIO_UDP_CONNRESET
            if (Config.LlUdpReceiveBufferBytes > 0) listener.ReceiveBufferSize = Config.LlUdpReceiveBufferBytes;
            if (Config.LlUdpSendBufferBytes > 0) listener.SendBufferSize = Config.LlUdpSendBufferBytes;
            listener.Bind(endpoint);
            socket = listener;
            Log.Info($"LL-CIoCIL-mini on UDP with DTLS 1.3 {listener.LocalEndPoint}, LL-auth {Config.LlAuthMode}");
        }
        catch { listener.Dispose(); throw; }
    }

    public async Task RunAsync(TimeSpan idleTimeout, CancellationToken stopping)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        Task reader = Task.Factory.StartNew(() => ReceiveLoop(socket!, lifetime.Token), CancellationToken.None,
            TaskCreationOptions.LongRunning, TaskScheduler.Default);
        Task writer = SendAsync(lifetime.Token);
        Task expiry = ExpireAsync(idleTimeout, lifetime.Token);
        try
        {
            await Task.WhenAny(reader, writer, expiry);
            lifetime.Cancel();
            await Task.WhenAll(reader, writer, expiry);
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested) { }
        finally { Dispose(); }
    }

    void ReceiveLoop(Socket listener, CancellationToken stopping)
    {
        byte[] buffer = new byte[ushort.MaxValue];
        EndPoint any = new IPEndPoint(listener.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Any : IPAddress.IPv6Any, 0);
        while (!stopping.IsCancellationRequested)
        {
            // Keep sends nonblocking. Poll first to avoid an exception on every idle read
            // and bound the time spent waiting for cancellation on a quiet listener.
            if (!listener.Poll(50_000, SelectMode.SelectRead)) continue;
            EndPoint remote = any;
            int count;
            try { count = listener.ReceiveFrom(buffer, SocketFlags.None, ref remote); }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.WouldBlock) { continue; }
            OnDataReceived?.Invoke(remote, buffer.AsSpan(0, count));
        }
    }

    // SharpDTLS can send handshake retransmissions from a timer as well as from the receive loop.
    public void Send(EndPoint endpoint, ReadOnlySpan<byte> datagram)
    {
        try { socket?.SendTo(datagram, SocketFlags.None, endpoint); }
        catch (Exception e) when (e is SocketException or ObjectDisposedException) { }
    }

    void OnConnectionCreated(object? sender, TlsConnectionBase connection) =>
        handshakes.TryAdd(connection, Stopwatch.GetTimestamp());

    void OnHandshakeFinished(object? sender, TlsConnectionBase connection)
    {
        handshakes.TryRemove(connection, out _);
        if (!connection.IsExternalPsk || connection.NegotiatedVersion != DtlsVersion.Dtls13)
        {
            connection.Close();
            return;
        }
        var endpoint = (IPEndPoint)connection.RemoteEndPoint;
        lock (lifecycle)
        {
            if (disposed || connection.IsClosed) return;
            if (sessions.ContainsKey(endpoint)) owner.CloseSecure(endpoint);
            sessions[endpoint] = new Session(connection);
        }
    }

    void OnApplicationData(TlsConnectionBase connection, ReadOnlySpan<byte> data)
    {
        if (data.Length is <= 0 or > MaxFrameBytes) return;
        var endpoint = (IPEndPoint)connection.RemoteEndPoint;
        lock (lifecycle)
        {
            if (disposed || !sessions.TryGetValue(endpoint, out var session) || session.Connection != connection) return;
            Volatile.Write(ref session.LastHeard, Stopwatch.GetTimestamp());
            byte[] buffer = ArrayPool<byte>.Shared.Rent(data.Length);
            var frame = buffer.AsSpan(0, data.Length);
            try
            {
                data.CopyTo(frame);
                owner.ReceiveSecure(frame, endpoint);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(frame);
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
    }

    void OnConnectionClosed(object? sender, TlsConnectionBase connection)
    {
        handshakes.TryRemove(connection, out _);
        var endpoint = (IPEndPoint)connection.RemoteEndPoint;
        lock (lifecycle)
        {
            if (disposed || !sessions.TryGetValue(endpoint, out var session) || session.Connection != connection) return;
            owner.CloseSecure(endpoint);
            sessions.TryRemove(endpoint, out _);
        }
    }

    async Task ExpireAsync(TimeSpan idleTimeout, CancellationToken stopping)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        while (await timer.WaitForNextTickAsync(stopping))
        {
            foreach (var (connection, started) in handshakes)
                if (Stopwatch.GetElapsedTime(started) >= HandshakeTimeout && !connection.IsHandshakeComplete) connection.Close();
            foreach (var session in sessions.Values)
                if (Stopwatch.GetElapsedTime(Volatile.Read(ref session.LastHeard)) >= idleTimeout) session.Connection.Close();
        }
    }

    public bool CanSendFragments(IPEndPoint endpoint) =>
        sessions.TryGetValue(endpoint, out var session) && session.CanSendFragments;

    public bool TrySend(ReadOnlySpan<byte> frame, IPEndPoint endpoint)
    {
        if (outgoing.Reader.Count >= QueueSize || !sessions.TryGetValue(endpoint, out var session)) return false;
        bool fragment = session.CanSendFragments && frame.Length > FragmentRecordBytes && LlPacket.IsData(frame);
        int limit = fragment ? LlPacket.MaxDatagram : Math.Min(MaxFrameBytes, session.Connection.MaxApplicationDataSize);
        if (frame.Length > limit) return false;
        var item = new Outgoing(session, ArrayPool<byte>.Shared.Rent(frame.Length), frame.Length, fragment);
        bool queued = false;
        try
        {
            frame.CopyTo(item.Buffer);
            queued = outgoing.Writer.TryWrite(item);
            return queued;
        }
        finally
        {
            // Only a successful write transfers ownership to the reader.
            if (!queued) Release(item);
        }
    }

    static void Release(Outgoing item)
    {
        CryptographicOperations.ZeroMemory(item.Buffer.AsSpan(0, item.Length));
        ArrayPool<byte>.Shared.Return(item.Buffer);
    }

    static void SendFragments(Session session, ReadOnlySpan<byte> frame, CancellationToken stopping)
    {
        Span<byte> record = stackalloc byte[FragmentRecordBytes];
        "LLF1"u8.CopyTo(record);
        BinaryPrimitives.WriteUInt64BigEndian(record[4..], ++session.LastFrameId);
        BinaryPrimitives.WriteUInt16BigEndian(record[12..], (ushort)frame.Length);
        try
        {
            for (int offset = 0; offset < frame.Length; offset += FragmentDataBytes)
            {
                if (stopping.IsCancellationRequested || session.Connection.IsClosed) return;
                int length = Math.Min(FragmentDataBytes, frame.Length - offset);
                BinaryPrimitives.WriteUInt16BigEndian(record[14..], (ushort)(offset / FragmentDataBytes));
                frame.Slice(offset, length).CopyTo(record[FragmentHeaderBytes..]);
                session.Connection.SendApplicationData(record[..(FragmentHeaderBytes + length)]);
            }
        }
        finally { CryptographicOperations.ZeroMemory(record); }
    }

    async Task SendAsync(CancellationToken stopping)
    {
        // Call the DTLS engine outside the LL routing locks, since sending can dispatch DTLS events.
        await foreach (var item in outgoing.Reader.ReadAllAsync(stopping))
        {
            try
            {
                if (stopping.IsCancellationRequested) return;
                if (item.Session.Connection.IsClosed) continue;
                if (item.Fragment) SendFragments(item.Session, item.Buffer.AsSpan(0, item.Length), stopping);
                else item.Session.Connection.SendApplicationData(item.Buffer.AsSpan(0, item.Length));
            }
            catch (InvalidOperationException) when (item.Session.Connection.IsClosed) { }
            finally { Release(item); }
        }
    }

    public void Dispose()
    {
        lock (lifecycle)
        {
            if (disposed) return;
            disposed = true;
            sessions.Clear();
        }
        outgoing.Writer.TryComplete();
        while (outgoing.Reader.TryRead(out var item)) Release(item);
        server.ConnectionCreated -= OnConnectionCreated;
        server.HandshakeFinished -= OnHandshakeFinished;
        server.ApplicationDataReceived -= OnApplicationData;
        server.ConnectionClosed -= OnConnectionClosed;
        foreach (var connection in server.Connections) connection.Close();
        handshakes.Clear();
        socket?.Dispose();
    }

    sealed class Session(TlsConnectionBase connection)
    {
        public TlsConnectionBase Connection { get; } = connection;
        public bool CanSendFragments => Connection.ApplicationProtocol == FragmentProtocol &&
                                        Connection.MaxApplicationDataSize >= FragmentRecordBytes;
        public long LastHeard = Stopwatch.GetTimestamp();
        public ulong LastFrameId; // Used only by the send loop.
    }

    readonly record struct Outgoing(Session Session, byte[] Buffer, int Length, bool Fragment);
}
