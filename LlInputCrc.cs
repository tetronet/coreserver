using System.Buffers.Binary;
using System.IO.Hashing;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;

namespace CoreServer;

static class LlInputCrc
{
    public const uint ReflectedPolynomial = 0xedb88320;

    // System.IO.Hashing already vectorizes IEEE CRC-32 on x86 with PCLMULQDQ.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint HashToUInt32(ReadOnlySpan<byte> source) =>
        X86Base.IsSupported && !Pclmulqdq.IsSupported && source.Length >= 64
            ? SlicingBy8(source)
            : Crc32.HashToUInt32(source);

    internal static uint SlicingBy8(ReadOnlySpan<byte> source)
    {
        uint crc = uint.MaxValue;
        ref uint table = ref MemoryMarshal.GetArrayDataReference(Tables.Values);
        while (source.Length >= sizeof(ulong))
        {
            ulong block = BinaryPrimitives.ReadUInt64LittleEndian(source) ^ crc;
            // The oldest input byte has seven subsequent bytes to advance through.
            // Each byte index is in 0..255 and each table slice has 256 entries.
            crc = Unsafe.Add(ref table, 7 * 256 + (byte)block)
                ^ Unsafe.Add(ref table, 6 * 256 + (byte)(block >> 8))
                ^ Unsafe.Add(ref table, 5 * 256 + (byte)(block >> 16))
                ^ Unsafe.Add(ref table, 4 * 256 + (byte)(block >> 24))
                ^ Unsafe.Add(ref table, 3 * 256 + (byte)(block >> 32))
                ^ Unsafe.Add(ref table, 2 * 256 + (byte)(block >> 40))
                ^ Unsafe.Add(ref table, 1 * 256 + (byte)(block >> 48))
                ^ Unsafe.Add(ref table, (byte)(block >> 56));
            source = source[sizeof(ulong)..];
        }
        foreach (byte value in source)
            crc = Unsafe.Add(ref table, (byte)(crc ^ value)) ^ (crc >> 8);
        return ~crc;
    }

    // Only the scalar fallback needs the table.
    static class Tables
    {
        public static readonly uint[] Values = Build();

        static uint[] Build()
        {
            var tables = new uint[8 * 256];
            for (uint value = 0; value < 256; value++)
            {
                uint state = value;
                for (int bit = 0; bit < 8; bit++)
                    state = (state >> 1) ^ ((state & 1) != 0 ? ReflectedPolynomial : 0);
                tables[value] = state;
            }
            for (int slice = 1; slice < 8; slice++)
            {
                for (int value = 0; value < 256; value++)
                {
                    uint previous = tables[(slice - 1) * 256 + value];
                    tables[slice * 256 + value] = tables[(byte)previous] ^ (previous >> 8);
                }
            }
            return tables;
        }
    }
}
