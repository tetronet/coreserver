using System.Buffers.Binary;
using System.Security.Cryptography;

namespace CoreServer;

// CableEncryption v1.6 authenticates fresh P-256 ECDH shares using the wire's pre-shared key.
// The ordered public shares bind the handshake to its roles and to this connection. Only the
// ephemeral ECDH secret is used as input key material for the traffic keys.
static class CableEncryption
{
    public const int KeyBytes = 32;
    public const int TagBytes = 16;
    public const int NonceBytes = 12;
    public const int LengthBlock = 4 + TagBytes;           // encrypted length + its tag
    public const int Overhead = LengthBlock + TagBytes;    // per record, padding not counted
    // small packets (keep-alives, routes, short data) get 0..MaxPadding random bytes, so their sizes
    // don't give them away; big ones are not padded (that would only cost bandwidth)
    public const int MaxPadding = 255;
    const int PadBelow = 1024;
    const int CoordinateBytes = 32;
    const int ShareBytes = 2 * CoordinateBytes;
    const int ProofBytes = 32;
    const int HelloBytes = ShareBytes + ProofBytes;

    static ReadOnlySpan<byte> ClientHelloLabel => "CableEncryption v1.6 client hello"u8;
    static ReadOnlySpan<byte> ServerHelloLabel => "CableEncryption v1.6 server hello"u8;
    static ReadOnlySpan<byte> SessionLabel => "CableEncryption v1.6 session keys"u8;

    public static byte[] NewKey() => RandomNumberGenerator.GetBytes(KeyBytes);

    public static int Padding(int frameLength) =>
        frameLength < PadBelow ? RandomNumberGenerator.GetInt32(MaxPadding + 1) : 0;

    public static async Task<(CableCipher Send, CableCipher Receive)> HandshakeAsync(
        Stream stream, bool dialed, byte[][] keys, CancellationToken cancellation)
    {
        var hello = new byte[HelloBytes];
        var shares = new byte[2 * ShareBytes]; // client X||Y, then server X||Y
        var clientShare = shares.AsMemory(0, ShareBytes);
        var serverShare = shares.AsMemory(ShareBytes);
        byte[] key;
        if (dialed)
        {
            key = keys.Single();
        }
        else
        {
            // Authenticate before doing the more expensive ECDH work. Several wires can share an IP.
            await stream.ReadExactlyAsync(hello, cancellation);
            key = FindKey(keys, hello);
            hello.AsMemory(0, ShareBytes).CopyTo(clientShare);
        }

        var sessionKeys = new byte[3 * KeyBytes];
        try
        {
            // Dispose the ephemeral private key as soon as the session keys have been derived.
            using (var local = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
            {
                var point = local.ExportParameters(includePrivateParameters: false).Q;
                var localShare = dialed ? clientShare : serverShare;
                point.X!.CopyTo(localShare.Span);
                point.Y!.CopyTo(localShare.Span[CoordinateBytes..]);

                if (dialed)
                {
                    clientShare.CopyTo(hello);
                    HelloProof(key, ClientHelloLabel, clientShare.Span, hello.AsSpan(ShareBytes));
                    await stream.WriteAsync(hello, cancellation);
                    await stream.ReadExactlyAsync(hello, cancellation);
                    hello.AsMemory(0, ShareBytes).CopyTo(serverShare);
                    if (!MatchesHello(key, ServerHelloLabel, shares, hello.AsSpan(ShareBytes)))
                        throw new InvalidDataException("CableEncryption v1.6 server authentication failed");
                    DeriveSessionKeys(local, serverShare.Span, shares, sessionKeys);
                }
                else
                {
                    DeriveSessionKeys(local, clientShare.Span, shares, sessionKeys);
                    serverShare.CopyTo(hello);
                    HelloProof(key, ServerHelloLabel, shares, hello.AsSpan(ShareBytes));
                }
            }

            // Require the caller to prove possession of the new ECDH secret. A recorded client
            // hello alone can never open a link or make the server send an ICSP frame.
            byte[] finish = HMACSHA256.HashData(sessionKeys.AsSpan(2 * KeyBytes), shares);
            if (dialed)
            {
                await stream.WriteAsync(finish, cancellation);
            }
            else
            {
                await stream.WriteAsync(hello, cancellation);
                await stream.ReadExactlyAsync(hello.AsMemory(0, ProofBytes), cancellation);
                if (!CryptographicOperations.FixedTimeEquals(finish, hello.AsSpan(0, ProofBytes)))
                    throw new InvalidDataException("CableEncryption v1.6 client key confirmation failed");
            }

            int sendOffset = dialed ? 0 : KeyBytes;
            int receiveOffset = dialed ? KeyBytes : 0;
            var send = new CableCipher(sessionKeys.AsSpan(sendOffset, KeyBytes));
            try { return (send, new CableCipher(sessionKeys.AsSpan(receiveOffset, KeyBytes))); }
            catch { send.Dispose(); throw; }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionKeys);
        }
    }

    static byte[] FindKey(byte[][] keys, ReadOnlySpan<byte> hello)
    {
        foreach (byte[] key in keys)
        {
            if (MatchesHello(key, ClientHelloLabel, hello[..ShareBytes], hello[ShareBytes..]))
                return key;
        }
        throw new InvalidDataException("CableEncryption v1.6 client authentication failed");
    }

    static bool MatchesHello(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label,
        ReadOnlySpan<byte> shares, ReadOnlySpan<byte> proof)
    {
        Span<byte> expected = stackalloc byte[ProofBytes];
        HelloProof(key, label, shares, expected);
        return CryptographicOperations.FixedTimeEquals(expected, proof);
    }

    static void HelloProof(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label,
        ReadOnlySpan<byte> shares, Span<byte> proof)
    {
        Span<byte> input = stackalloc byte[label.Length + shares.Length];
        label.CopyTo(input);
        shares.CopyTo(input[label.Length..]);
        HMACSHA256.HashData(key, input, proof);
    }

    static void DeriveSessionKeys(ECDiffieHellman local, ReadOnlySpan<byte> remoteShare,
        ReadOnlySpan<byte> shares, Span<byte> sessionKeys)
    {
        byte[] secret;
        try
        {
            using var remote = ECDiffieHellman.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = remoteShare[..CoordinateBytes].ToArray(), Y = remoteShare[CoordinateBytes..].ToArray() },
            });
            using var remotePublic = remote.PublicKey;
            secret = local.DeriveRawSecretAgreement(remotePublic);
        }
        catch (CryptographicException e)
        {
            throw new InvalidDataException("Invalid CableEncryption v1.6 ECDH share", e);
        }
        try
        {
            Span<byte> salt = stackalloc byte[32];
            SHA256.HashData(shares, salt);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, sessionKeys, salt, SessionLabel);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }
}

// One direction of one connection. Not thread-safe: one sender, one receiver.
sealed class CableCipher : IDisposable
{
    readonly AesGcm aes;
    ulong counter;

    public CableCipher(ReadOnlySpan<byte> sessionKey) => aes = new AesGcm(sessionKey, CableEncryption.TagBytes);

    public void Dispose() => aes.Dispose();

    void NextNonce(Span<byte> nonce)
    {
        nonce[..4].Clear();
        BinaryPrimitives.WriteUInt64BigEndian(nonce[4..], counter++);
    }

    // Writes one record for an ICSP packet; dst must hold frame.Length + padding + Overhead bytes.
    public int Seal(ReadOnlySpan<byte> frame, int padding, Span<byte> dst)
    {
        Span<byte> nonce = stackalloc byte[CableEncryption.NonceBytes];
        int n = frame.Length + padding;
        var length = dst[..4];
        BinaryPrimitives.WriteUInt32BigEndian(length, (uint)n);
        NextNonce(nonce);
        aes.Encrypt(nonce, length, length, dst.Slice(4, CableEncryption.TagBytes));

        var body = dst.Slice(CableEncryption.LengthBlock, n);
        frame.CopyTo(body);
        body[frame.Length..].Clear(); // padding: encrypted, so it looks random anyway
        NextNonce(nonce);
        aes.Encrypt(nonce, body, body, dst.Slice(CableEncryption.LengthBlock + n, CableEncryption.TagBytes));
        return CableEncryption.Overhead + n;
    }

    // block = [length][tag], decrypted in place. False = wrong key or changed data.
    public bool OpenLength(Span<byte> block, out uint length)
    {
        length = 0;
        if (!Open(block[..4], block.Slice(4, CableEncryption.TagBytes))) return false;
        length = BinaryPrimitives.ReadUInt32BigEndian(block);
        return true;
    }

    // record = [body][tag]; the body is decrypted in place
    public bool OpenBody(Span<byte> record) =>
        Open(record[..^CableEncryption.TagBytes], record[^CableEncryption.TagBytes..]);

    // the body of a skipped (too big) record still used up a nonce
    public void SkipBody() => counter++;

    bool Open(Span<byte> data, ReadOnlySpan<byte> tag)
    {
        Span<byte> nonce = stackalloc byte[CableEncryption.NonceBytes];
        NextNonce(nonce);
        try
        {
            aes.Decrypt(nonce, data, tag, data);
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            return false;
        }
    }
}
