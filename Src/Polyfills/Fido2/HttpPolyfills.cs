// Old-target polyfill (net472 only); see Documentation/netframework-port.md.
// HttpClient/HttpContent overloads added in .NET 5, as extension methods so the call sites stay unchanged.
#if !NET
#nullable enable
using System;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Fido2NetLib;

internal static class HttpPolyfills
{
    /// <summary>
    /// The body is buffered inside GetAsync (ResponseContentRead), which honours the token on .NET Framework; a
    /// non-success status throws HttpRequestException, as on .NET 5+.
    /// </summary>
    public static async Task<string> GetStringAsync(this HttpClient client, Uri? requestUri, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await client.GetAsync(requestUri, HttpCompletionOption.ResponseContentRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync().ConfigureAwait(false);
    }

    public static Task<string> GetStringAsync(this HttpClient client, string? requestUri, CancellationToken cancellationToken) =>
        GetStringAsync(client, CreateUri(requestUri), cancellationToken);

    public static async Task<byte[]> GetByteArrayAsync(this HttpClient client, Uri? requestUri, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await client.GetAsync(requestUri, HttpCompletionOption.ResponseContentRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
    }

    public static Task<byte[]> GetByteArrayAsync(this HttpClient client, string? requestUri, CancellationToken cancellationToken) =>
        GetByteArrayAsync(client, CreateUri(requestUri), cancellationToken);

    /// <summary>
    /// Cancelling abandons the read; the caller disposes the response, which aborts the transfer.
    /// </summary>
    public static Task<string> ReadAsStringAsync(this HttpContent content, CancellationToken cancellationToken) =>
        content.ReadAsStringAsync().WaitAsync(cancellationToken);

    /// <inheritdoc cref="ReadAsStringAsync(HttpContent, CancellationToken)"/>
    public static Task<byte[]> ReadAsByteArrayAsync(this HttpContent content, CancellationToken cancellationToken) =>
        content.ReadAsByteArrayAsync().WaitAsync(cancellationToken);

    /// <summary>
    /// Synchronous send (.NET 5+). The asynchronous send runs on the thread pool, so blocking here cannot deadlock on
    /// the classic ASP.NET synchronization context; HttpClient.Timeout and MaxResponseContentBufferSize still apply.
    /// </summary>
    public static HttpResponseMessage Send(this HttpClient client, HttpRequestMessage request, HttpCompletionOption completionOption) =>
        Task.Run(() => client.SendAsync(request, completionOption)).GetAwaiter().GetResult();

    /// <inheritdoc cref="Send(HttpClient, HttpRequestMessage, HttpCompletionOption)"/>
    public static Stream ReadAsStream(this HttpContent content) =>
        Task.Run(() => content.ReadAsStreamAsync()).GetAwaiter().GetResult();

    private static Uri? CreateUri(string? uri) => string.IsNullOrEmpty(uri) ? null : new Uri(uri, UriKind.RelativeOrAbsolute);
}
#endif
