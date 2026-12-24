using System.Net;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using CoreServer;

try
{
    Config.Load(args);
    Inspection.Initialize();
}
catch (Exception e) when (e is ConfigException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException or InvalidDataException)
{
    Log.Error($"Bad configuration: {e.Message}");
    return 1;
}

if (Math.Pow(10, Config.SmlaLength) < Config.MaxClients)
{
    Log.Error($"WARNING: only {Math.Pow(10, Config.SmlaLength)} slave addresses exist but MaxClients is {Config.MaxClients}");
}

if (!Config.RawwsEnabled)
{
    var background = Host.CreateApplicationBuilder(args);
    ConfigureHost(background);
    Log.Info($"Core server {Config.LocalAddress}: RAWWS disabled, config: {Config.Path}");
    await RunServerAsync(background.Build());
    return 0;
}

if (Config.UseTls)
{
    try
    {
        Tls.Load();
    }
    catch (Exception e)
    {
        Log.Error($"Cannot read TLS certificate files: {e.Message}");
        return 1;
    }
    Tls.ReloadOnSighup();
}

var builder = WebApplication.CreateSlimBuilder(args);
ConfigureHost(builder);
// Small kernel send buffers (accepted sockets inherit them from the listener): otherwise the OS
// auto-grows them to megabytes, the send loop never sees backpressure and a slow peer's packets
// wait there for seconds, out of reach of MaxQueueDelayMs.
// NOTE: don't set UnsafePreferInlineScheduling. Tested: a client that floods without pause then keeps
// the I/O thread busy, other clients miss their pings and get dropped (and big TLS packets got 2.5x slower).
builder.WebHost.UseSockets(o => o.CreateBoundListenSocket = endpoint =>
{
    var socket = SocketTransportOptions.CreateDefaultBoundListenSocket(endpoint);
    socket.SendBufferSize = Config.SocketSendBufferBytes;
    return socket;
});
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.AddServerHeader = false;
    kestrel.Limits.MaxResponseBufferSize = Config.SocketSendBufferBytes;
    static void ConfigureTls(ListenOptions listen)
    {
        listen.Protocols = HttpProtocols.Http1;
        listen.UseHttps(new TlsHandshakeCallbackOptions
        {
            OnConnection = _ => ValueTask.FromResult(Tls.Options),
        });
    }

    if (Config.UseTls && Config.TlsListenAddresses.Length > 0)
    {
        foreach (var ip in Config.TlsListenAddresses.Distinct())
            kestrel.Listen(ip, Config.Port, ConfigureTls);
        kestrel.Listen(IPAddress.Loopback, Config.Port, listen => listen.Protocols = HttpProtocols.Http1);
    }
    else
    {
        kestrel.ListenAnyIP(Config.Port, listen =>
        {
            if (Config.UseTls) ConfigureTls(listen);
            else listen.Protocols = HttpProtocols.Http1;
        });
    }
});

var app = builder.Build();
var stopping = app.Lifetime.ApplicationStopping;

// the WebSocket gets a BatchingStream under it, so the send loop can write many messages at once
app.Use((context, next) =>
{
    var upgrade = context.Features.Get<IHttpUpgradeFeature>();
    if (upgrade is { IsUpgradableRequest: true })
        context.Features.Set<IHttpUpgradeFeature>(new BatchingStream.UpgradeFeature(upgrade, context.Features));
    return next(context);
});

// raw WebSocket, no compression; dead connections are dropped after missing one ping
app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = Config.Heartbeat,
    KeepAliveTimeout = Config.Heartbeat,
});

// every path accepts the WebSocket upgrade
app.Run(async context =>
{
    if (!context.WebSockets.IsWebSocketRequest)
    {
        context.Response.StatusCode = StatusCodes.Status426UpgradeRequired;
        return;
    }

    var ip = context.Connection.RemoteIpAddress ?? IPAddress.None;
    if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();

    // like the old server: accept the first subprotocol the client offers, if any
    var requested = context.WebSockets.WebSocketRequestedProtocols;
    using var ws = await context.WebSockets.AcceptWebSocketAsync(
        new WebSocketAcceptContext { SubProtocol = requested.Count > 0 ? requested[0] : null });

    if (!Registry.TryConnect(ip))
    {
        Log.Debug($"Connection refused (too many clients): {ip}");
        try { await ws.CloseOutputAsync((System.Net.WebSockets.WebSocketCloseStatus)1013, "Try again later", CancellationToken.None); }
        catch { /* client is gone already */ }
        return;
    }

    try
    {
        await new Peer(ws, ip, context.Features.Get<BatchingStream>()).RunAsync(stopping);
    }
    finally
    {
        Registry.Disconnect(ip);
    }
});

Log.Info($"Core server {Config.LocalAddress} listening on port {Config.Port} ({(Config.UseTls ? "wss" : "ws")}), config: {Config.Path}");
await RunServerAsync(app);
return 0;

static void ConfigureHost(IHostApplicationBuilder builder)
{
    builder.Logging.SetMinimumLevel(LogLevel.Warning);
    builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(2));
    if (Config.LlUdpEnabled) builder.Services.AddHostedService<LlUdp>();
    if (Config.LlDtlsEnabled) builder.Services.AddSingleton<IHostedService>(_ => new LlUdp(secure: true));
}

static async Task RunServerAsync(IHost host)
{
    var stopping = host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping;
    _ = Inspection.ReloadAsync(stopping);
    _ = Config.ReloadLlDtlsPsksAsync(stopping);
    IcspNet.Start(stopping);
    await host.RunAsync();
}
