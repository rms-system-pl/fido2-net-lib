using System.Web;
using System.Web.Mvc;
using System.Web.Routing;

namespace Fido2Demo.NetFramework
{
    public class MvcApplication : HttpApplication
    {
        protected void Application_Start()
        {
            MvcHandler.DisableMvcResponseHeader = true;
            RouteConfig.RegisterRoutes(RouteTable.Routes);
            PasskeyConfig.Register();
        }
    }
}
