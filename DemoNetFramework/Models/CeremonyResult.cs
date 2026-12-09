using System;

namespace Fido2Demo.NetFramework.Models
{
    /// <summary>
    /// The JSON the ceremony endpoints return when they do not return WebAuthn options:
    /// <c>{ "status": "ok" | "error", "errorMessage", "userName", "redirectUrl" }</c>.
    /// </summary>
    public sealed class CeremonyResult
    {
        public string Status { get; set; }

        public string ErrorMessage { get; set; }

        public string UserName { get; set; }

        public string RedirectUrl { get; set; }

        public static CeremonyResult Success(string userName, string redirectUrl)
        {
            return new CeremonyResult { Status = "ok", UserName = userName, RedirectUrl = redirectUrl };
        }

        public static CeremonyResult Failure(string message)
        {
            return new CeremonyResult { Status = "error", ErrorMessage = message };
        }

        /// <summary>The exception's message, with the inner exception's when there is one.</summary>
        public static CeremonyResult Failure(Exception exception)
        {
            string message = exception.InnerException == null
                ? exception.Message
                : exception.Message + " (" + exception.InnerException.Message + ")";

            return Failure(message);
        }
    }
}
