using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace CoreServer;

sealed partial class LlUdp
{
    [LibraryImport("ws2_32.dll", EntryPoint = "recvfrom", SetLastError = true)]
    private static unsafe partial int ReceiveNative(nint handle, byte* buffer, int length,
        int flags, byte* address, ref int addressLength);

    // This thread owns both line management and input. Poll only after WSAEWOULDBLOCK
    // so bursts need one receive syscall per datagram and idle shutdown stays bounded.
    unsafe void RunDirect(CancellationToken stopping)
    {
        var address = new SocketAddress(socket.AddressFamily);
        var previous = new SocketAddress(socket.AddressFamily);
        var template = new IPEndPoint(Config.LlUdpAddress, 0);
        IPEndPoint? remote = null;
        byte[] bytes = new byte[ushort.MaxValue];
        long next = Stopwatch.GetTimestamp() + Stopwatch.Frequency;
        // ExecuteAsync joins this loop before disposing the socket.
        nint handle = socket.SafeHandle.DangerousGetHandle();
        fixed (byte* data = bytes, name = address.Buffer.Span)
        {
            while (!stopping.IsCancellationRequested)
            {
                long now = Stopwatch.GetTimestamp();
                if (now >= next)
                {
                    Maintain();
                    next = now + Stopwatch.Frequency;
                }
                int size = address.Buffer.Length;
                int n = ReceiveNative(handle, data, bytes.Length, 0, name, ref size);
                if (n < 0)
                {
                    int error = Marshal.GetLastPInvokeError();
                    if (error != (int)SocketError.WouldBlock) throw new SocketException(error);
                    socket.Poll(50_000, SelectMode.SelectRead);
                    continue;
                }
                address.Size = size;
                if (remote == null || !address.Equals(previous))
                {
                    remote = (IPEndPoint)template.Create(address);
                    previous.Size = size;
                    address.Buffer.Span[..size].CopyTo(previous.Buffer.Span);
                }
                Receive(bytes.AsSpan(0, n), remote);
            }
        }
    }
}
