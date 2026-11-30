using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Google.Protobuf;
using Grpc.Core;
using Grpc.Core.Interceptors;
namespace ArMoney.Assistant.Adapters.Rpc;

public sealed class AssistantRpcCredentials(string key) : Interceptor
{
    public static bool ValidKey(string value) => Regex.IsMatch(value,"^[!-~]{32,256}$");
    public static string Authenticate(Metadata metadata,string key,bool health)
    {
        if(!ValidKey(key)) throw Denied();
        string Single(string name)
        {
            var values=metadata.Where(e=>e.Key==name).ToArray();
            if(values.Length!=1 || values[0].IsBinary) throw Denied();
            return values[0].Value;
        }
        foreach(var entry in metadata)
            if(entry.Key=="authorization" || entry.Key.StartsWith("x-identity-",StringComparison.Ordinal) ||
                (entry.Key=="x-service-key" || entry.Key=="x-assistant-gateway-key" || entry.Key.StartsWith("x-armoney-",StringComparison.Ordinal) && entry.Key.EndsWith("-key",StringComparison.Ordinal))) throw Denied();
        var supplied=Single("x-gateway-assistant-key");
        if(!ValidKey(supplied) || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(supplied),Encoding.ASCII.GetBytes(key))) throw Denied();
        if(health)
        { if(metadata.Any(e=>e.Key=="x-assistant-delegation")) throw Denied(); return ""; }
        var handle=Single("x-assistant-delegation");
        if(!Regex.IsMatch(handle,"^[A-Za-z0-9_-]{43}$")) throw Denied();
        return handle;
    }
    private static RpcException Denied()=>new(new Status(StatusCode.Unauthenticated,"invalid_credentials"));
    public override async Task<TResponse> UnaryServerHandler<TRequest,TResponse>(TRequest request,ServerCallContext context,UnaryServerMethod<TRequest,TResponse> continuation)
    {
        var health=context.Method=="/grpc.health.v1.Health/Check";
        if(!health && context.Method!="/armoney.assistant.v1.AssistantRpc/Respond") throw Denied();
        // The same routing pipeline also serves HTTP health. RPCs require the private TLS listener.
        if(!context.GetHttpContext().Request.IsHttps || await context.GetHttpContext().Connection.GetClientCertificateAsync(context.CancellationToken) is null) throw Denied();
        if(metadataBytes(context.RequestHeaders)>16384) throw Denied();
        var handle=Authenticate(context.RequestHeaders,key,health);
        context.UserState["assistant-delegation"]=handle;
        if(request is not IMessage message || message.CalculateSize()>4096) throw new RpcException(new Status(StatusCode.ResourceExhausted,"request_too_large"));
        var response=await continuation(request,context);
        if(response is not IMessage reply || reply.CalculateSize()>(health?4096:32768)) throw new RpcException(new Status(StatusCode.Unavailable,"service_unavailable"));
        return response;
    }
    private static int metadataBytes(Metadata metadata)=>metadata.Sum(e=>Encoding.UTF8.GetByteCount(e.Key)+(e.IsBinary?e.ValueBytes.Length:Encoding.UTF8.GetByteCount(e.Value)));
}
