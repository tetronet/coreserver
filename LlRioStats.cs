using System.Diagnostics;

namespace CoreServer;

// Per listener. Receive-side counters belong to the I/O thread. Bridge posts and
// snapshots share the RIO request lock. A slot can span multiple reporting intervals.
sealed class LlRioStats(int slots)
{
    internal enum Drop { RxStatus, Oversize, RxPost, TxPost, NoSlot, Line, Crc, Address, Mtu, Ttl, TxStatus, Format }
    readonly long[] acquired = new long[slots];
    readonly long[] drops = new long[Enum.GetValues<Drop>().Length];
    readonly long[] commit = new long[9], recycle = new long[9];
    readonly long[] sizes = new long[6]; // 1, 2, 3-4, 5-8, 9-16, >16
    long rxEmpty, rxFull, txEmpty, txFull, rxCount, txCount, commits, packets;
    int minRx = slots, peakTx;
    long start = Stopwatch.GetTimestamp();

    public void Reject(Drop reason) => drops[(int)reason]++;

    public void Dequeued(bool send, int count, int batch, int remaining)
    {
        if (send)
        {
            txCount += count;
            if (count == 0) txEmpty++;
            if (count == batch) txFull++;
        }
        else
        {
            rxCount += count;
            minRx = Math.Min(minRx, remaining);
            if (count == 0) rxEmpty++;
            if (count == batch) rxFull++;
        }
    }

    public void Acquired(int slot, long timestamp) => acquired[slot] = timestamp;
    public void Posted(int pending) => peakTx = Math.Max(peakTx, pending);

    public void Reposted(int slot)
    {
        if (acquired[slot] == 0) return;
        Record(recycle, acquired[slot]);
        acquired[slot] = 0;
    }

    public void Committed(int count, long since)
    {
        Record(commit, since);
        commits++;
        packets += count;
        sizes[count switch { 1 => 0, 2 => 1, <= 4 => 2, <= 8 => 3, <= 16 => 4, _ => 5 }]++;
    }

    static void Record(long[] histogram, long since)
    {
        double us = (Stopwatch.GetTimestamp() - since) * (1e6 / Stopwatch.Frequency);
        histogram[us switch
        {
            <= 1 => 0, <= 4 => 1, <= 16 => 2, <= 64 => 3, <= 256 => 4,
            <= 1024 => 5, <= 4096 => 6, <= 16384 => 7, _ => 8
        }]++;
    }

    public string Snapshot(int pendingRx, int pendingTx)
    {
        long now = Stopwatch.GetTimestamp();
        var line = $"RIO t={now} ms={Stopwatch.GetElapsedTime(start, now).TotalMilliseconds:F1} " +
            $"rx={rxCount} empty/full={rxEmpty}/{rxFull} minRx={minRx} tx={txCount} empty/full={txEmpty}/{txFull} peakTx={peakTx} " +
            $"commits={commits} packets={packets} sizes={string.Join(',', sizes)} commit_us={string.Join(',', commit)} " +
            $"recycle_us={string.Join(',', recycle)} drops={string.Join(',', drops)}";
        start = now;
        rxCount = txCount = rxEmpty = txEmpty = rxFull = txFull = commits = packets = 0;
        minRx = pendingRx;
        peakTx = pendingTx;
        Array.Clear(commit);
        Array.Clear(recycle);
        Array.Clear(sizes);
        Array.Clear(drops);
        return line;
    }
}
