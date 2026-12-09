// Old-target polyfill (netstandard2.0 / net472 only); see Documentation/netframework-port.md.
#if !NET
#nullable enable
using System;
using System.Threading;

namespace System.Threading.Tasks;

internal static class TaskPolyfills
{
    /// <summary>.NET 6 Task&lt;TResult&gt;.WaitAsync(CancellationToken): cancels the wait, not the task.</summary>
    public static async Task<TResult> WaitAsync<TResult>(this Task<TResult> task, CancellationToken cancellationToken)
    {
        if (task is null)
            throw new ArgumentNullException(nameof(task));

        if (task.IsCompleted || !cancellationToken.CanBeCanceled)
            return await task.ConfigureAwait(false);

        cancellationToken.ThrowIfCancellationRequested();

        var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        using (cancellationToken.Register(static state => ((TaskCompletionSource<bool>)state!).TrySetResult(true), cancelled))
        {
            if (await Task.WhenAny(task, cancelled.Task).ConfigureAwait(false) != task)
                throw new TaskCanceledException(Task.FromCanceled(cancellationToken));
        }

        return await task.ConfigureAwait(false);
    }
}
#endif
