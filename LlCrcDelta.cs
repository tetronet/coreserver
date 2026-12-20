using System.Numerics;

namespace CoreServer;

// IEEE CRC-32 with reflected bit order, as used by System.IO.Hashing.Crc32.
static class LlCrcDelta
{
    const int StateBits = 32;
    static readonly uint[] HopDeltas = BuildHopDeltas();
    static readonly uint[] ZeroBytePowers = BuildZeroBytePowers();

    // The two CRC computations have the same initial state, final complement and length.
    // XOR cancels those terms, so advance only the difference introduced by the changed bytes.
    public static uint AfterHopDecrement(uint verifiedCrc, ushort hops, int suffixLength)
    {
        uint delta = HopDeltas[BitOperations.TrailingZeroCount((uint)hops)];
        uint remaining = (uint)suffixLength;
        while (remaining != 0)
        {
            int power = BitOperations.TrailingZeroCount(remaining);
            delta = Apply(ZeroBytePowers.AsSpan(power * StateBits, StateBits), delta);
            remaining &= remaining - 1;
        }
        return verifiedCrc ^ delta;
    }

    static uint[] BuildHopDeltas()
    {
        var deltas = new uint[16];
        for (int bit = 0; bit < deltas.Length; bit++)
        {
            // Decrement flips the trailing zeros and the first set bit. Max Hops is big-endian.
            uint changed = (1u << (bit + 1)) - 1;
            deltas[bit] = AdvanceZeroByte(AdvanceZeroByte(changed >> 8) ^ (byte)changed);
        }
        return deltas;
    }

    static uint[] BuildZeroBytePowers()
    {
        // Each matrix stores the CRC effect of appending 2^power zero bytes to each basis state.
        // Sixteen powers cover any suffix in an LL UDP datagram.
        var powers = new uint[16 * StateBits];
        for (int bit = 0; bit < StateBits; bit++)
            powers[bit] = AdvanceZeroByte(1u << bit);
        for (int power = 1; power < 16; power++)
        {
            var previous = powers.AsSpan((power - 1) * StateBits, StateBits);
            for (int bit = 0; bit < StateBits; bit++)
                powers[power * StateBits + bit] = Apply(previous, previous[bit]);
        }
        return powers;
    }

    static uint Apply(ReadOnlySpan<uint> columns, uint state)
    {
        uint result = 0;
        while (state != 0)
        {
            result ^= columns[BitOperations.TrailingZeroCount(state)];
            state &= state - 1;
        }
        return result;
    }

    static uint AdvanceZeroByte(uint state)
    {
        for (int bit = 0; bit < 8; bit++)
            state = (state >> 1) ^ ((state & 1) != 0 ? LlInputCrc.ReflectedPolynomial : 0);
        return state;
    }
}
