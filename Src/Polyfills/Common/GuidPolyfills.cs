// Old-target polyfill (netstandard2.0 / net472 only); see Documentation/netframework-port.md.
// Helper behind the narrow #if at the `new Guid(span, bigEndian: true)` call sites: a constructor cannot be supplied by
// an extension member. Same contract as the .NET 8 constructor: exactly 16 bytes (ArgumentException otherwise), with
// Data1, Data2 and Data3 read big-endian and Data4 as is.
#if !NET
#nullable enable
using System;

namespace Fido2NetLib;

internal static class GuidPolyfills
{
    public static Guid CreateBigEndian(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 16)
            throw new ArgumentException("Byte array for Guid must be exactly 16 bytes long.", nameof(bytes));

        byte[] littleEndian = bytes.ToArray();
        Swap(littleEndian, 0, 3); // Data1 (uint)
        Swap(littleEndian, 1, 2);
        Swap(littleEndian, 4, 5); // Data2 (ushort)
        Swap(littleEndian, 6, 7); // Data3 (ushort)

        // Guid(byte[]) reads Data1, Data2 and Data3 little-endian on every platform.
        return new Guid(littleEndian);
    }

    private static void Swap(byte[] array, int i, int j) => (array[i], array[j]) = (array[j], array[i]);
}
#endif
