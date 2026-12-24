using System.Buffers.Binary;
using System.IO.Hashing;
using System.Text;

namespace CoreServer;

static class LlPacket
{
    public const int MaxDatagram = 65507;
    public static ReadOnlySpan<byte> Connect => "LL-CIoCIL-min"u8;
    public static ReadOnlySpan<byte> Disconnect => "LLcntbrk"u8;
    public static ReadOnlySpan<byte> DisconnectResponse => "LLStermok"u8;
    public static ReadOnlySpan<byte> KeepAlive => [0x77, 0x99, 0x77, 0x99];
    public static ReadOnlySpan<byte> KeptAlive => [0x22, 0xff, 0x22, 0xff];
    public static ReadOnlySpan<byte> Auth => [0x76, 0x80];
    public static ReadOnlySpan<byte> AuthOk => [0xd3, 0xf2];
    static ReadOnlySpan<byte> Data => [0x56, 0x92, 0x3f, 0xfd];
    public static bool IsData(ReadOnlySpan<byte> frame) => frame.StartsWith(Data);
    const byte Last = 0xfa, More = 0x27;
    const int FixedDataBytes = 38; // prefix, lengths, numeric fields and CRC
    static readonly UTF8Encoding Utf8 = new(false, true);

    static bool ValidControlCrc(ReadOnlySpan<byte> frame, int min) =>
        frame.Length >= min && Crc32.HashToUInt32(frame[..^4]) == BinaryPrimitives.ReadUInt32BigEndian(frame[^4..]);

    public static string? ReadConnect(ReadOnlySpan<byte> frame)
    {
        if (!frame.StartsWith(Connect) || !ValidControlCrc(frame, Connect.Length + 6)) return null;
        var r = new Icsp.Cursor(frame[Connect.Length..^4]);
        var address = r.Take(r.U8());
        byte device = r.U8();
        if (!r.Ok || device is not (0x00 or 0xff)) return null;
        // Invalid addresses, including non-ASCII bytes, go through SMLA.
        return Ascii.IsValid(address) ? Encoding.ASCII.GetString(address) : "";
    }

    public static byte[] ConnectResponse(string? smla, ushort mtu, ulong timeoutNs)
    {
        byte[] frame = new byte[Connect.Length + 1 + (smla == null ? 0 : smla.Length + 1) + 2 + 8 + 4];
        var w = new Icsp.Writer(frame);
        w.Bytes(Connect);
        w.U8(smla == null ? (byte)0x28 : (byte)0x2a);
        if (smla != null) w.ShortAscii(smla);
        w.U16(mtu);
        w.U64(timeoutNs);
        BinaryPrimitives.WriteUInt32BigEndian(w.Free, Crc32.HashToUInt32(frame.AsSpan(0, w.Position)));
        return frame;
    }

    public static string? ReadAuth(ReadOnlySpan<byte> frame)
    {
        if (!ValidControlCrc(frame, 8)) return null;
        var r = new Icsp.Cursor(frame[Auth.Length..^4]);
        var name = r.Take(r.U8());
        var password = r.Take(r.U8());
        if (!r.Ok || r.Remaining != 0 || name.IsEmpty || password.IsEmpty) return null;
        try
        {
            string login = Utf8.GetString(name);
            return Inspection.Verify(login, password) ? login : null;
        }
        catch (DecoderFallbackException) { return null; }
    }

    public static bool TryReadData(ReadOnlySpan<byte> frame, out Icsp.TransmitView packet,
                                   out int hopsOffset, out int forwardLength) =>
        TryReadData(frame, out packet, out hopsOffset, out forwardLength, out _);

    public static bool TryReadData(ReadOnlySpan<byte> frame, out Icsp.TransmitView packet,
                                   out int hopsOffset, out int forwardLength, out bool crcError)
    {
        crcError = false;
        packet = default;
        hopsOffset = forwardLength = 0;
        if (frame.Length < FixedDataBytes || !frame.StartsWith(Data)) return false;
        if (LlInputCrc.HashToUInt32(frame[..^4]) != BinaryPrimitives.ReadUInt32LittleEndian(frame[^4..]))
        {
            crcError = true;
            return false;
        }
        var r = new Icsp.Cursor(frame[Data.Length..^4]);
        packet.Destination = r.Take(r.U8());
        packet.Source = r.Take(r.U8());
        packet.QueryType = r.Take(r.U8());
        packet.ConnectionId = r.U32();
        byte last = r.U8();
        packet.IsLast = last == Last;
        packet.PacketNo = r.U64();
        packet.MessageId = r.U64();
        hopsOffset = frame.Length - 4 - r.Remaining;
        packet.Hops = r.U16();
        packet.Data = r.Take(r.U16());
        packet.Metadata = r.Take(r.U16());
        // Padding before the input CRC belongs to the incoming line only.
        forwardLength = frame.Length - r.Remaining;
        return r.Ok && last is Last or More && Ascii.IsValid(packet.QueryType) && Ascii.IsValid(packet.Metadata);
    }

    public static void DecrementHops(Span<byte> frame, int hopsOffset, ushort hops, bool lengthUnchanged)
    {
        BinaryPrimitives.WriteUInt16BigEndian(frame[hopsOffset..], (ushort)(hops - 1));
        if (!lengthUnchanged)
        {
            WriteDataCrc(frame); // line padding was removed
            return;
        }
        // TryReadData already verified the full input, including the CRC at this offset.
        uint crc = BinaryPrimitives.ReadUInt32LittleEndian(frame[^4..]);
        int suffixLength = frame.Length - sizeof(uint) - hopsOffset - sizeof(ushort);
        BinaryPrimitives.WriteUInt32LittleEndian(frame[^4..], LlCrcDelta.AfterHopDecrement(crc, hops, suffixLength));
    }

    public static int DataSize(in Icsp.TransmitView packet, ReadOnlySpan<char> destination) =>
        FixedDataBytes + destination.Length + packet.Source.Length + packet.QueryType.Length
        + packet.Data.Length + packet.Metadata.Length;

    public static void WriteData(Span<byte> frame, in Icsp.TransmitView packet, ReadOnlySpan<char> destination, ushort hops)
    {
        var w = new Icsp.Writer(frame);
        w.Bytes(Data);
        w.ShortAscii(destination);
        w.U8((byte)packet.Source.Length);
        w.Bytes(packet.Source);
        w.U8((byte)packet.QueryType.Length);
        w.Bytes(packet.QueryType);
        w.U32(packet.ConnectionId);
        w.U8(packet.IsLast ? Last : More);
        w.U64(packet.PacketNo);
        w.U64(packet.MessageId);
        w.U16(hops);
        w.U16((ushort)packet.Data.Length);
        w.Bytes(packet.Data);
        w.U16((ushort)packet.Metadata.Length);
        w.Bytes(packet.Metadata);
        WriteDataCrc(frame);
    }

    static void WriteDataCrc(Span<byte> frame) =>
        BinaryPrimitives.WriteUInt32LittleEndian(frame[^4..], Crc32.HashToUInt32(frame[..^4]));
}
