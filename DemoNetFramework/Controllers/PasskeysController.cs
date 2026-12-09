using System;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Mvc;

using Fido2Demo.NetFramework.Infrastructure;
using Fido2Demo.NetFramework.Models;
using Fido2Demo.NetFramework.Services;

namespace Fido2Demo.NetFramework.Controllers
{
    /// <summary>
    /// The JSON endpoints that Scripts/webauthn.js calls. Each ceremony has two: the options for the browser, then the
    /// browser's response. The options are kept in the session in between and removed before the response is
    /// verified, so a challenge can be answered only once, whether the attempt succeeds or not.
    /// </summary>
    public class PasskeysController : Controller
    {
        public const string SignedInUserKey = "passkeys.signedInUser";

        private const string RegistrationOptionsKey = "passkeys.registrationOptions";
        private const string SignInOptionsKey = "passkeys.signInOptions";
        private const string SignInUserKey = "passkeys.signInUser";

        private readonly PasskeyService _passkeys = PasskeyConfig.Service;

        [HttpPost]
        public ActionResult RegistrationOptions(string userName, string displayName)
        {
            try
            {
                string optionsJson = _passkeys.CreateRegistrationOptions(userName, displayName);
                Session[RegistrationOptionsKey] = optionsJson;
                return JsonText.FromJson(optionsJson);
            }
            catch (Exception exception)
            {
                return JsonText.FromObject(CeremonyResult.Failure(exception));
            }
        }

        [HttpPost]
        public async Task<ActionResult> Register(CancellationToken cancellationToken)
        {
            string optionsJson = TakeFromSession(RegistrationOptionsKey);

            if (optionsJson == null)
            {
                return JsonText.FromObject(CeremonyResult.Failure("The registration has expired. Start it again."));
            }

            try
            {
                string userName = await _passkeys.CompleteRegistrationAsync(optionsJson, JsonText.ReadBody(Request), cancellationToken);
                return JsonText.FromObject(CeremonyResult.Success(userName, null));
            }
            catch (Exception exception)
            {
                return JsonText.FromObject(CeremonyResult.Failure(exception));
            }
        }

        [HttpPost]
        public ActionResult SignInOptions(string userName)
        {
            try
            {
                string optionsJson = _passkeys.CreateSignInOptions(userName);
                Session[SignInOptionsKey] = optionsJson;
                Session[SignInUserKey] = userName.Trim();
                return JsonText.FromJson(optionsJson);
            }
            catch (Exception exception)
            {
                return JsonText.FromObject(CeremonyResult.Failure(exception));
            }
        }

        [HttpPost]
        public async Task<ActionResult> SignIn(CancellationToken cancellationToken)
        {
            string optionsJson = TakeFromSession(SignInOptionsKey);
            string userName = TakeFromSession(SignInUserKey);

            if (optionsJson == null || userName == null)
            {
                return JsonText.FromObject(CeremonyResult.Failure("The sign-in has expired. Start it again."));
            }

            try
            {
                await _passkeys.CompleteSignInAsync(userName, optionsJson, JsonText.ReadBody(Request), cancellationToken);

                // A demo stand-in for signing the user in. A real application issues its authentication cookie here
                // (OWIN cookie authentication or FormsAuthentication), with a new session.
                Session[SignedInUserKey] = userName;
                return JsonText.FromObject(CeremonyResult.Success(userName, Url.Action("Dashboard", "Home")));
            }
            catch (Exception exception)
            {
                return JsonText.FromObject(CeremonyResult.Failure(exception));
            }
        }

        [HttpPost]
        public ActionResult SignOut()
        {
            Session.Remove(SignedInUserKey);
            return RedirectToAction("Index", "Home");
        }

        private string TakeFromSession(string key)
        {
            string value = Session[key] as string;
            Session.Remove(key);
            return value;
        }
    }
}
