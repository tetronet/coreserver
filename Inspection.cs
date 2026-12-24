using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CoreServer;

static class Inspection
{
    static string UsersPath => Path.Combine(Path.GetDirectoryName(Config.Path)!, "users.json");
    static Dictionary<string, byte[]> users = new(StringComparer.Ordinal);
    static bool Enabled => (Config.RawwsEnabled && Config.InspectionMode != "off") ||
                           ((Config.LlUdpEnabled || Config.LlDtlsEnabled) && Config.LlAuthMode != "off");

    public static void Initialize()
    {
        if (!Enabled) return;
        LoadUsers();
        Registry.LoadBindings();
    }

    static string Field(JsonElement obj, string name)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(name, out var field) ||
            field.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(field.GetString()))
            throw new InvalidDataException($"Expected a nonempty {name} string.");
        return field.GetString()!;
    }

    static void LoadUsers()
    {
        using var doc = JsonDocument.Parse(File.ReadAllBytes(UsersPath));
        if (doc.RootElement.ValueKind != JsonValueKind.Array) throw new InvalidDataException("users.json must contain an array.");
        var next = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var entry in doc.RootElement.EnumerateArray())
        {
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(Field(entry, "password")));
            if (!next.TryAdd(Field(entry, "login"), hash)) throw new InvalidDataException("Duplicate login in users.json.");
        }
        Volatile.Write(ref users, next);
    }

    public static async Task ReloadAsync(CancellationToken stopping)
    {
        if (!Enabled) return;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        try
        {
            while (await timer.WaitForNextTickAsync(stopping))
            {
                try { LoadUsers(); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or InvalidDataException or InvalidOperationException)
                {
                    Log.Error("Cannot reload users.json; retaining previous users.");
                }
            }
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested) { }
    }

    // A null login is an explicit refusal. Invalid frames and credentials fail inspection.
    public static bool ReadAnswer(ReadOnlyMemory<byte> frame, out string? login)
    {
        login = null;
        try
        {
            using var doc = JsonDocument.Parse(frame);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Array && root.GetArrayLength() == 1 &&
                root[0].ValueKind == JsonValueKind.String && root[0].ValueEquals("no-inspection")) return true;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("inspected", out var body)) return false;
            var name = Field(body, "login");
            if (!Verify(name, Encoding.UTF8.GetBytes(Field(body, "password")))) return false;
            login = name;
            return true;
        }
        catch (Exception e) when (e is JsonException or InvalidDataException or InvalidOperationException) { return false; }
    }

    public static bool Verify(string login, ReadOnlySpan<byte> password)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(password, hash);
        return Volatile.Read(ref users).TryGetValue(login, out var expected) &&
               CryptographicOperations.FixedTimeEquals(hash, expected);
    }
}
