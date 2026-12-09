// Old-target polyfill (netstandard2.0 / net472 only); see Documentation/netframework-port.md.
// Collection members that are missing downlevel (netstandard2.1 / .NET Core 2.0+), as classic extension methods.
#if !NET
#nullable enable
using System;

namespace System.Collections.Generic;

internal static class CollectionPolyfills
{
    /// <summary>Enables <c>foreach (var (key, value) in dictionary)</c>.</summary>
    public static void Deconstruct<TKey, TValue>(this KeyValuePair<TKey, TValue> pair, out TKey key, out TValue value)
    {
        key = pair.Key;
        value = pair.Value;
    }

    /// <summary>
    /// Same contract as Dictionary.TryAdd: returns false for an existing key, throws ArgumentNullException for a null
    /// key. An instance TryAdd (ConcurrentDictionary) still wins over this extension.
    /// </summary>
    public static bool TryAdd<TKey, TValue>(this IDictionary<TKey, TValue> dictionary, TKey key, TValue value)
    {
        if (dictionary is null)
            throw new ArgumentNullException(nameof(dictionary));

        if (dictionary.ContainsKey(key))
            return false;

        dictionary.Add(key, value);
        return true;
    }
}
#endif
