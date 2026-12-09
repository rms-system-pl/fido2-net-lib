// Old-target polyfill (netstandard2.0 / net472 only); see Documentation/netframework-port.md.
#if !NET
#nullable enable
namespace System.Net.Mime;

internal static class MediaTypeNamesPolyfills
{
    extension(MediaTypeNames.Application)
    {
        public static string Json => "application/json";
    }
}
#endif
