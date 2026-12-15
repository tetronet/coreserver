using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace CoreServer;

// One private router and one persistent Streaming Destination per config file.
static class I2p
{
    const string Alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    static readonly HashSet<string> neighbors = Config.Wires.Where(w => w.IsI2p)
        .Select(w => w.Host.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);

    public static bool IsAddress(string value)
    {
        string host = value.ToLowerInvariant();
        return host.Length == 60 && host.EndsWith(".b32.i2p", StringComparison.Ordinal)
            && host[..52].All(Alphabet.Contains) && host[51] is 'a' or 'q';
    }

    static string Address(string destination)
    {
        return Address(Convert.FromBase64String(destination.Replace('-', '+').Replace('~', '/')).AsSpan());
    }

    static string Address(ReadOnlySpan<byte> destination)
    {
        byte[] hash = SHA256.HashData(destination);
        int bits = 0, pending = 0;
        var result = new StringBuilder(60);
        foreach (byte b in hash)
        {
            pending = (pending << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                result.Append(Alphabet[(pending >> bits) & 31]);
            }
        }
        if (bits != 0) result.Append(Alphabet[(pending << (5 - bits)) & 31]);
        return result.Append(".b32.i2p").ToString();
    }

    public static async Task RunAsync(CancellationToken stop)
    {
        string dir = Config.Path + ".i2p";
        while (!stop.IsCancellationRequested)
        {
            try
            {
                if (OperatingSystem.IsWindows()) Directory.CreateDirectory(dir);
                else Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                using var owner = new FileStream(Path.Combine(dir, "owner.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                await RunRouterAsync(dir, stop);
            }
            catch (Exception e) when (!stop.IsCancellationRequested) { Log.Error($"I2P: {e.Message}"); }
            catch (OperationCanceledException) { return; }
            if (!stop.IsCancellationRequested)
                try { await Task.Delay(5000, stop); } catch (OperationCanceledException) { return; }
        }
    }

    static async Task RunRouterAsync(string dir, CancellationToken stop)
    {
        string path = Path.Combine(dir, "destination.key");
        string? identity = File.Exists(path) ? await File.ReadAllTextAsync(path, stop) : null;
        if (identity != null)
        {
            // SAM private keys start with the public Destination: 384 bytes of keys,
            // followed by a certificate type, a two-byte length, and the certificate.
            byte[] bytes = Convert.FromBase64String(identity.Replace('-', '+').Replace('~', '/'));
            try
            {
                if (bytes.Length < 387) throw new InvalidDataException("Truncated I2P identity");
                int length = 387 + BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(385));
                if (length >= bytes.Length) throw new InvalidDataException("Truncated I2P identity");
                Log.Info($"I2P address: {Address(bytes.AsSpan(0, length))}");
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        Log.Info("I2P: starting router and establishing a Streaming session");
        string bundle = Path.Combine(AppContext.BaseDirectory, "vendor", "i2pd");
        string binary = Path.Combine(bundle, RuntimeInformation.RuntimeIdentifier, OperatingSystem.IsWindows() ? "i2pd.exe" : "i2pd");
        if (!File.Exists(binary)) throw new FileNotFoundException($"Missing bundled router {binary}");
        if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(binary) & UnixFileMode.UserExecute) == 0)
            File.SetUnixFileMode(binary, File.GetUnixFileMode(binary) | UnixFileMode.UserExecute);
        using var reservation = new TcpListener(IPAddress.Loopback, 0);
        reservation.Start();
        int port = ((IPEndPoint)reservation.LocalEndpoint).Port;
        var info = new ProcessStartInfo(binary) { WorkingDirectory = dir, UseShellExecute = false, CreateNoWindow = true };
        if (OperatingSystem.IsLinux())
            info.Environment["LD_LIBRARY_PATH"] = Path.GetDirectoryName(binary);
        foreach (string arg in new[] { $"--datadir={dir}", $"--certsdir={Path.Combine(bundle, "certificates")}",
            "--log=file", $"--logfile={Path.Combine(dir, "router.log")}",
            "--reseed.verify=true", "--http.enabled=false", "--httpproxy.enabled=false", "--socksproxy.enabled=false",
            "--sam.enabled=true", "--sam.address=127.0.0.1", $"--sam.port={port}", "--upnp.enabled=false" })
            info.ArgumentList.Add(arg);
        reservation.Stop();
        using var desktop = OperatingSystem.IsWindows() ? new RouterDesktop() : null;
        using var router = OperatingSystem.IsWindows() ? desktop!.Start(info) : Process.Start(info) ?? throw new IOException("Cannot start i2pd");
        void Kill() { try { if (!router.HasExited) router.Kill(true); } catch (InvalidOperationException) { } }
        using var shutdown = stop.Register(Kill);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
        router.EnableRaisingEvents = true;
        void Exited(object? sender, EventArgs args) => lifetime.Cancel();
        router.Exited += Exited;
        try
        {
            if (router.HasExited) throw new IOException($"i2pd exited ({router.ExitCode}), see router.log");
            var token = lifetime.Token;
            Socket control;
            using (var startup = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                startup.CancelAfter(TimeSpan.FromMinutes(10));
                while (true)
                {
                    try { control = await OpenAsync(port, startup.Token); break; }
                    catch (SocketException) { await Task.Delay(250, startup.Token); }
                }
            }
            using (control)
            using (var stream = new NetworkStream(control))
            {
                if (identity == null)
                {
                    string generated = await Command(stream, "DEST GENERATE SIGNATURE_TYPE=7", token);
                    string key = Field(generated, "PRIV");
                    string tmp = path + ".new";
                    var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
                    if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                    await using (var output = new FileStream(tmp, options))
                    {
                        await output.WriteAsync(Encoding.ASCII.GetBytes(key), token);
                        output.Flush(flushToDisk: true);
                    }
                    File.Move(tmp, path);
                    identity = key;
                    Log.Info($"I2P address: {Address(Field(generated, "PUB"))}");
                }
                string id = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
                Check(await Command(stream, $"SESSION CREATE STYLE=STREAM ID={id} DESTINATION={identity} i2cp.leaseSetEncType=4", token));
                Log.Info("I2P: Streaming session ready");
                var loops = Task.WhenAll(neighbors.Select(n => PeerLoop(port, id, n, token))
                    .Append(PeerLoop(port, id, null, token)));
                // In SAM 3.1 the session socket stays idle and EOF invalidates every stream ID.
                try
                {
                    await stream.ReadExactlyAsync(new byte[1], token);
                    throw new IOException("Unexpected data on SAM control connection");
                }
                finally
                {
                    await lifetime.CancelAsync();
                    try { await loops; } catch (OperationCanceledException) when (token.IsCancellationRequested) { }
                }
            }
        }
        finally
        {
            router.Exited -= Exited;
            Kill();
            await router.WaitForExitAsync();
        }
    }

    static async Task PeerLoop(int port, string id, string? peer, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            Socket? socket = null;
            try
            {
                socket = await OpenAsync(port, token);
                using var stream = new NetworkStream(socket);
                string remote;
                if (peer == null)
                {
                    Check(await Command(stream, $"STREAM ACCEPT ID={id} SILENT=false", token));
                    remote = Address((await Line(stream, token)).Split(' ')[0]);
                    if (!neighbors.Contains(remote)) continue;
                }
                else
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                    timeout.CancelAfter(TimeSpan.FromSeconds(90));
                    Check(await Command(stream, $"STREAM CONNECT ID={id} DESTINATION={peer} SILENT=false", timeout.Token));
                    remote = peer;
                }
                var link = new IcspLink(socket, peer != null, remote, [], i2p: true);
                socket = null; // link owns it
                var run = RunLink(link, token);
                if (peer == null) continue; // accept other neighbors while this link is up
                await run;
                if (link.DuplicateOf is { } other) await other.Closed.WaitAsync(token);
            }
            catch (Exception e) when (!token.IsCancellationRequested) { Log.Debug($"I2P {peer ?? "accept"}: {e.Message}"); }
            finally { socket?.Dispose(); }
            await Task.Delay(Config.IcspReconnectMs, token);
        }
    }

    static async Task RunLink(IcspLink link, CancellationToken token)
    {
        using var shutdown = token.Register(() => link.Close("I2P router stopped"));
        await link.RunAsync();
    }

    static async Task<Socket> OpenAsync(int port, CancellationToken token)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, port, token);
            using var stream = new NetworkStream(socket);
            Check(await Command(stream, "HELLO VERSION MIN=3.1 MAX=3.1", token));
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    static async Task<string> Command(NetworkStream stream, string command, CancellationToken token)
    {
        await stream.WriteAsync(Encoding.ASCII.GetBytes(command + "\n"), token);
        return await Line(stream, token);
    }

    // Do not read beyond LF: ICSP frames may already follow the SAM response.
    static async Task<string> Line(NetworkStream stream, CancellationToken token)
    {
        var bytes = new byte[8192];
        for (int i = 0; i < bytes.Length; i++)
        {
            await stream.ReadExactlyAsync(bytes.AsMemory(i, 1), token);
            if (bytes[i] == 10) return Encoding.ASCII.GetString(bytes, 0, i).TrimEnd('\r');
        }
        throw new InvalidDataException("Oversized SAM reply");
    }

    static string Field(string line, string name)
    {
        string prefix = name + "=";
        foreach (string field in line.Split(' '))
            if (field.StartsWith(prefix, StringComparison.Ordinal)) return field[prefix.Length..];
        throw new InvalidDataException($"Missing SAM field {name}");
    }

    static void Check(string reply)
    {
        string result = Field(reply, "RESULT");
        if (result != "OK") throw new IOException($"SAM returned {result}");
    }
}


