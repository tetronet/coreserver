using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace CoreServer;

// Linux's 64-bit glibc socket ABI. The RX slots also own the outgoing bytes until Flush returns.
sealed unsafe partial class LlLinuxBatch
{
    const int Capacity = 32;
    const int DatagramSize = ushort.MaxValue;
    const int AddressSize = 28; // sizeof(sockaddr_in6), large enough for either IP family
    const int Again = 11, Interrupted = 4, NotImplemented = 38, PermissionDenied = 1;
    const int DontWait = 0x40, Truncated = 0x20;
    const int Inet = 2, Inet6 = 10;
    const string Libc = "libc.so.6";

    [StructLayout(LayoutKind.Sequential)]
    struct IoVector
    {
        public byte* Base;
        public nuint Length;
    }

    [StructLayout(LayoutKind.Explicit, Size = 64)]
    struct Message
    {
        // msghdr, followed by mmsghdr.msg_len.
        [FieldOffset(0)] public byte* Name;
        [FieldOffset(8)] public uint NameLength;
        [FieldOffset(16)] public IoVector* Iov;
        [FieldOffset(24)] public nuint IovCount;
        [FieldOffset(48)] public int Flags;
        [FieldOffset(56)] public uint Length;
    }

    [LibraryImport(Libc, EntryPoint = "recvmmsg", SetLastError = true)]
    private static partial int ReceiveMany(int fd, Message* messages, uint count, int flags, nint timeout);

    [LibraryImport(Libc, EntryPoint = "sendmmsg", SetLastError = true)]
    private static partial int SendMany(int fd, Message* messages, uint count, int flags);

    readonly record struct Forwarded(int Slot, int Length, IPEndPoint Endpoint);
    readonly LlUdp owner;
    long receiveCalls, received, sendCalls, sentNative, partialSends, dropped, fallbacks;
    int maxBatch;

    public void Report()
    {
        if (Config.LlUdpDiagnostics || dropped != 0 || fallbacks != 0)
            Log.Info($"LL UDP recvmmsg calls={receiveCalls} packets={received} max={maxBatch} " +
                $"sendmmsg calls={sendCalls} packets={sentNative} partial={partialSends} dropped={dropped} fallback={fallbacks}");
    }
    readonly int fd;
    readonly byte[] datagrams = GC.AllocateUninitializedArray<byte>(Capacity * DatagramSize, pinned: true);
    readonly byte[] addresses = GC.AllocateUninitializedArray<byte>(Capacity * AddressSize, pinned: true);
    readonly IoVector[] receiveVectors = GC.AllocateArray<IoVector>(Capacity, pinned: true);
    readonly Message[] receiveMessages = GC.AllocateArray<Message>(Capacity, pinned: true);
    readonly Forwarded[] outgoing = new Forwarded[Capacity];
    int outgoingCount;
    bool nativeSend = true;

    LlLinuxBatch(Socket socket, LlUdp owner)
    {
        this.owner = owner;
        // LlUdp owns the socket and awaits the receive loop before disposing it.
        fd = socket.SafeHandle.DangerousGetHandle().ToInt32();
        fixed (byte* data = datagrams, names = addresses)
        fixed (IoVector* vectors = receiveVectors)
        {
            for (int i = 0; i < Capacity; i++)
            {
                vectors[i] = new IoVector { Base = data + i * DatagramSize, Length = DatagramSize };
                receiveMessages[i] = new Message { Name = names + i * AddressSize, Iov = vectors + i, IovCount = 1 };
            }
        }
    }

    public static LlLinuxBatch? TryCreate(Socket socket, LlUdp owner)
    {
        if (!Config.LlUdpLinuxBatching || !OperatingSystem.IsLinux() ||
            RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.Arm64) ||
            !NativeLibrary.TryLoad(Libc, out nint libc)) return null;
        try
        {
            return NativeLibrary.TryGetExport(libc, "recvmmsg", out _) &&
                   NativeLibrary.TryGetExport(libc, "sendmmsg", out _) ? new LlLinuxBatch(socket, owner) : null;
        }
        finally { NativeLibrary.Free(libc); }
    }

    // Returns -1 if the syscall is unavailable or blocked. The portable loop can use the same socket.
    public int Receive()
    {
        for (int i = 0; i < Capacity; i++) receiveMessages[i].NameLength = AddressSize;
        int count;
        fixed (Message* messages = receiveMessages)
            count = ReceiveMany(fd, messages, Capacity, DontWait, 0);
        receiveCalls++;
        if (count >= 0)
        {
            received += count;
            maxBatch = Math.Max(maxBatch, count);
            return count;
        }
        int error = Marshal.GetLastPInvokeError();
        return error switch
        {
            Again or Interrupted => 0,
            NotImplemented or PermissionDenied => -1,
            _ => throw new IOException($"LL UDP recvmmsg failed (errno {error}).")
        };
    }

    public Span<byte> Read(int slot, out IPEndPoint? endpoint)
    {
        var message = receiveMessages[slot];
        endpoint = null;
        if ((message.Flags & Truncated) != 0 || message.Length > LlPacket.MaxDatagram) return default;
        var address = addresses.AsSpan(slot * AddressSize, AddressSize);
        int family = MemoryMarshal.Read<ushort>(address);
        IPAddress? ip = family switch
        {
            Inet when message.NameLength >= 16 => new IPAddress(address.Slice(4, 4)),
            Inet6 when message.NameLength >= AddressSize => new IPAddress(address.Slice(8, 16), MemoryMarshal.Read<uint>(address[24..])),
            _ => null
        };
        if (ip == null) return default;
        endpoint = new IPEndPoint(ip, BinaryPrimitives.ReadUInt16BigEndian(address[2..]));
        return datagrams.AsSpan(slot * DatagramSize, (int)message.Length);
    }

    public void Queue(int slot, int length, IPEndPoint endpoint) =>
        outgoing[outgoingCount++] = new Forwarded(slot, length, endpoint);

    public void Flush()
    {
        int count = outgoingCount;
        if (count == 0) return;
        outgoingCount = 0;
        int sent = 0;
        if (nativeSend)
        {
            byte* names = stackalloc byte[count * AddressSize];
            IoVector* vectors = stackalloc IoVector[count];
            Message* messages = stackalloc Message[count];
            fixed (byte* data = datagrams)
            {
                for (int i = 0; i < count; i++)
                {
                    var item = outgoing[i];
                    byte* name = names + i * AddressSize;
                    int addressLength = WriteAddress(new Span<byte>(name, AddressSize), item.Endpoint);
                    vectors[i] = new IoVector { Base = data + item.Slot * DatagramSize, Length = (nuint)item.Length };
                    messages[i] = new Message {
                        Name = name, NameLength = (uint)addressLength, Iov = vectors + i, IovCount = 1
                    };
                }

                while (sent < count)
                {
                    int result = SendMany(fd, messages + sent, (uint)(count - sent), DontWait);
                    sendCalls++;
                    if (result > 0)
                    {
                        if (result < count - sent) partialSends++;
                        sentNative += result;
                        if (Config.LlUdpDiagnostics) Interlocked.Add(ref owner.LocalSent, result);
                        sent += result;
                        continue;
                    }
                    int error = result < 0 ? Marshal.GetLastPInvokeError() : Again;
                    if (error == Interrupted) continue;
                    if (error == Again) { dropped += count - sent; return; }
                    if (error is NotImplemented or PermissionDenied)
                    {
                        nativeSend = false;
                        Log.Info($"LL UDP: sendmmsg disabled (errno {error}), using SendTo");
                    }
                    break; // isolate a per-destination error by trying the unsent datagrams individually
                }
            }
        }
        for (int i = sent; i < count; i++)
        {
            var item = outgoing[i];
            fallbacks++;
            if (owner.Send(datagrams.AsSpan(item.Slot * DatagramSize, item.Length), item.Endpoint) && Config.LlUdpDiagnostics)
                Interlocked.Increment(ref owner.LocalSent);
        }
    }

    static int WriteAddress(Span<byte> address, IPEndPoint endpoint)
    {
        address.Clear();
        var ip = endpoint.Address;
        bool v6 = ip.AddressFamily == AddressFamily.InterNetworkV6;
        MemoryMarshal.Write(address, (ushort)(v6 ? Inet6 : Inet));
        BinaryPrimitives.WriteUInt16BigEndian(address[2..], (ushort)endpoint.Port);
        ip.TryWriteBytes(address[(v6 ? 8 : 4)..], out _);
        if (v6) MemoryMarshal.Write(address[24..], (uint)ip.ScopeId);
        return v6 ? AddressSize : 16;
    }
}
