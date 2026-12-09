using System.Web.Mvc;

using Fido2Demo.NetFramework.Models;

namespace Fido2Demo.NetFramework.Controllers
{
    public class HomeController : Controller
    {
        /// <summary>Register a passkey, or sign in with one.</summary>
        public ActionResult Index()
        {
            return View();
        }

        /// <summary>The signed-in user's passkeys.</summary>
        public ActionResult Dashboard()
        {
            string userName = Session[PasskeysController.SignedInUserKey] as string;

            if (userName == null)
            {
                return RedirectToAction("Index");
            }

            DashboardViewModel model = PasskeyConfig.Service.GetDashboard(userName);
            return View(model);
        }
    }
}
