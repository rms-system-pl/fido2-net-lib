using System.IO;
using System.Text;
using System.Text.Json;
using System.Web;
using System.Web.Mvc;

namespace Fido2Demo.NetFramework.Infrastructure
{
    /// <summary>
    /// JSON in and out with System.Text.Json, which the Fido2 types are annotated for. MVC 5's own JSON support
    /// (JavaScriptSerializer for Json() results, JsonValueProviderFactory for model binding) does not understand those
    /// annotations, such as base64url byte arrays, so the passkey endpoints read and write the JSON themselves.
    /// </summary>
    public static class JsonText
    {
        private static readonly JsonSerializerOptions WebOptions = new JsonSerializerOptions(JsonSerializerDefaults.Web);

        /// <summary>A response with JSON that is already serialized, such as <c>CredentialCreateOptions.ToJson()</c>.</summary>
        public static ContentResult FromJson(string json)
        {
            return new ContentResult
            {
                Content = json,
                ContentType = "application/json",
                ContentEncoding = Encoding.UTF8
            };
        }

        /// <summary>A response with <paramref name="value"/> serialized with camelCase names.</summary>
        public static ContentResult FromObject(object value)
        {
            return FromJson(JsonSerializer.Serialize(value, value.GetType(), WebOptions));
        }

        /// <summary>The request body as UTF-8 text.</summary>
        public static string ReadBody(HttpRequestBase request)
        {
            Stream body = request.InputStream;
            body.Position = 0;

            using (StreamReader reader = new StreamReader(body, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true))
            {
                return reader.ReadToEnd();
            }
        }
    }
}
