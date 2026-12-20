using System.Net;
using System.Security.Cryptography;

namespace CoreServer;

// Who is connected and under which address.
// Every registered address is a direct slave "<LocalAddress>-NNN" with exactly SmlaLength digits,
// so the table is a plain array indexed by NNN: no hashing, no strings on the hot path.
// Lookups (every packet) are lock-free; changes (rare) go under one lock.
static class Registry
{
    static readonly int space = (int)Math.Pow(10, Config.SmlaLength);
    static readonly ILocalPeer?[] slots = new ILocalPeer?[space];
    static readonly Dictionary<IPAddress, int> perIp = new();
    static readonly Lock gate = new();
    static int clients;

    static readonly Dictionary<string, string> byLogin = new(StringComparer.Ordinal);
    static readonly Dictionary<string, string> owner = new(StringComparer.Ordinal);
    static string BindingsPath => Path.Combine(Path.GetDirectoryName(Config.Path)!, "smla-bindings.json");
    static FileStream? bindingsLock;

    public static void LoadBindings()
    {
        // A second writer with a stale snapshot could otherwise overwrite a reservation.
        bindingsLock = new FileStream(BindingsPath + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        byte[] bytes;
        try { bytes = File.ReadAllBytes(BindingsPath); }
        catch (FileNotFoundException) { return; }
        using var doc = System.Text.Json.JsonDocument.Parse(bytes);
        if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object)
            throw new InvalidDataException("Invalid smla-bindings.json object.");
        foreach (var row in doc.RootElement.EnumerateObject())
        {
            string? address = row.Value.ValueKind == System.Text.Json.JsonValueKind.String ? row.Value.GetString() : null;
            if (string.IsNullOrEmpty(row.Name) || address == null || Addresses.Parse(address) is not { } blocks ||
                !Addresses.IsSlave(blocks) || string.Join('-', blocks) != address ||
                !owner.TryAdd(address, row.Name) || !byLogin.TryAdd(row.Name, address))
                throw new InvalidDataException("Invalid or duplicate SMLA binding.");
        }
    }

    // Called under gate, before publishing the address or sending success to the peer.
    static bool Bind(string login, string address)
    {
        string temp = BindingsPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                using var json = new System.Text.Json.Utf8JsonWriter(file);
                json.WriteStartObject();
                foreach (var pair in byLogin) json.WriteString(pair.Key, pair.Value);
                json.WriteString(login, address);
                json.WriteEndObject();
                json.Flush();
                file.Flush(true);
            }
            File.Move(temp, BindingsPath, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Error("Could not save SMLA reservation.");
            return false;
        }
        finally
        {
            try { File.Delete(temp); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Log.Error("Could not remove temporary bindings file."); }
        }
        byLogin.Add(login, address);
        owner.Add(address, login);
        return true;
    }

    // slave = the digits of the slave block, e.g. "850"
    public static ILocalPeer? FindSlave(ReadOnlySpan<char> slave)
    {
        if (slave.Length != Config.SmlaLength) return null;
        return Volatile.Read(ref slots[SlotOf(slave)]);
    }

    // digits only (checked by the caller), at most SmlaLength of them
    static int SlotOf(ReadOnlySpan<char> digits)
    {
        int n = 0;
        foreach (char c in digits) n = n * 10 + (c - '0');
        return n;
    }

    // === connection limits ===
    public static bool TryConnect(IPAddress ip)
    {
        lock (gate)
        {
            int fromIp = perIp.GetValueOrDefault(ip);
            if (clients >= Config.MaxClients || fromIp >= Config.MaxClientsPerIp) return false;
            perIp[ip] = fromIp + 1;
            clients++;
            return true;
        }
    }

    public static void Disconnect(IPAddress ip)
    {
        lock (gate)
        {
            clients--;
            int left = perIp.GetValueOrDefault(ip, 1) - 1;
            if (left <= 0) perIp.Remove(ip); else perIp[ip] = left;
        }
    }

    // === addresses ===
    // Picks and registers a free random slave address, or returns null if (practically) none is left.
    public static string? TryAllocate(ILocalPeer peer)
    {
        lock (gate)
        {
            if (peer.Login is string login && byLogin.TryGetValue(login, out string? saved))
                return TryClaim(peer, saved) ? saved : null;
            for (int i = 0; i < Config.MaxAddressAllocationAttempts; i++)
            {
                int slot = RandomNumberGenerator.GetInt32(space);
                if (slots[slot] == null)
                {
                    string address = Config.LocalAddress + "-" + slot.ToString().PadLeft(Config.SmlaLength, '0');
                    if (owner.ContainsKey(address)) continue;
                    if (peer.Login != null && !Bind(peer.Login, address)) return null;
                    Register(peer, address, slot);
                    return address;
                }
            }
        }
        return null;
    }

    // Registers a requested slave address (Addresses.IsSlave) unless somebody else is online under it (no hijacking).
    public static bool TryClaim(ILocalPeer peer, string address, bool reserve = false)
    {
        int slot = SlotOf(address.AsSpan(address.Length - Config.SmlaLength));
        lock (gate)
        {
            if (owner.TryGetValue(address, out var login) && login != peer.Login) return false;
            if (peer.Login != null && byLogin.TryGetValue(peer.Login, out var saved) && saved != address) return false;
            var holder = slots[slot];
            if (holder != null && holder != peer && holder.IsOpen) return false;
            if (reserve && peer.Login is string name && !byLogin.ContainsKey(name) && !Bind(name, address)) return false;
            Register(peer, address, slot);
            return true;
        }
    }

    static void Register(ILocalPeer peer, string address, int slot)
    {
        peer.SetAddress(address, slot);
        Volatile.Write(ref slots[slot], peer); // publishes the peer's address fields too
    }

    // Frees the peer's address, but only if it still belongs to this peer.
    public static void Release(ILocalPeer peer)
    {
        if (peer.Address != null) Interlocked.CompareExchange(ref slots[peer.Slot], null, peer);
    }
}
