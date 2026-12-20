namespace CoreServer;

interface ILocalPeer
{
    string? Address { get; }
    string? Login { get; }
    int Slot { get; }
    bool IsOpen { get; }
    void SetAddress(string address, int slot);
}
