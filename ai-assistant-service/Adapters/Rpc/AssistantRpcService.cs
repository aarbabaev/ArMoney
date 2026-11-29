using System.Text.Json;
using ArMoney.Assistant.Application;
using ArMoney.Assistant.Domain;
using Grpc.Core;
using Grpc.Health.V1;
using Wire=ArMoney.Assistant.Rpc.V1;
namespace ArMoney.Assistant.Adapters.Rpc;

public sealed record AssistantRpcRuntime(AssistantTurn Turn,SemaphoreSlim Permits,Func<CancellationToken,Task<bool>> Ready,Func<bool>? ConfigReady=null);
public sealed class AssistantRpcService(AssistantRpcRuntime runtime) : Wire.AssistantRpc.AssistantRpcBase
{
    public override async Task<Wire.RespondReply> Respond(Wire.RespondRequest request,ServerCallContext context)
    {
        static Wire.RespondReply Reject(Wire.RejectionCode code)=>new() { Rejection=new Wire.Rejection { Code=code } };
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(context.CancellationToken);
        var remaining=context.Deadline==DateTime.MaxValue?TimeSpan.FromSeconds(30):context.Deadline-DateTime.UtcNow;
        if(remaining<=TimeSpan.Zero) throw new RpcException(new Status(StatusCode.DeadlineExceeded,"deadline_exceeded"));
        deadline.CancelAfter(remaining<TimeSpan.FromSeconds(30)?remaining:TimeSpan.FromSeconds(30));
        if(!request.HasMessage) return Reject(Wire.RejectionCode.InvalidRequest);
        try { AssistantTurn.ValidateMessage(request.Message); } catch(InvalidInputException) { return Reject(Wire.RejectionCode.InvalidRequest); }
        if(runtime.ConfigReady is not null && !runtime.ConfigReady()) return Reject(Wire.RejectionCode.ServiceUnavailable);
        if(!await runtime.Permits.WaitAsync(0,deadline.Token)) return Reject(Wire.RejectionCode.ServerBusy);
        try
        {
            var answer=await runtime.Turn.Execute(request.Message,(string)context.UserState["assistant-delegation"],deadline.Token);
            // Preserve the existing JSON response bound as well as the protobuf wire bound.
            if(JsonSerializer.SerializeToUtf8Bytes(answer,new JsonSerializerOptions { PropertyNamingPolicy=JsonNamingPolicy.SnakeCaseLower }).Length>32768) return Reject(Wire.RejectionCode.ServiceUnavailable);
            return new Wire.RespondReply { Answer=AssistantRpcMapping.Encode(answer) };
        }
        catch(UnauthorizedException) { return Reject(Wire.RejectionCode.InvalidCredentials); }
        catch(InvalidInputException) { return Reject(Wire.RejectionCode.InvalidRequest); }
        catch(OperationCanceledException) { throw new RpcException(new Status(context.CancellationToken.IsCancellationRequested?StatusCode.Cancelled:StatusCode.DeadlineExceeded,"request_cancelled")); }
        catch { return Reject(Wire.RejectionCode.ServiceUnavailable); }
        finally { runtime.Permits.Release(); }
    }
}
public sealed class AssistantRpcHealth(AssistantRpcRuntime runtime) : Health.HealthBase
{
    public override async Task<HealthCheckResponse> Check(HealthCheckRequest request,ServerCallContext context)
    {
        if(request.Service is not ("" or "armoney.assistant.v1.AssistantRpc")) throw new RpcException(new Status(StatusCode.NotFound,"unknown_service"));
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(context.CancellationToken);timeout.CancelAfter(TimeSpan.FromSeconds(5));
        bool ready;
        try { ready=await runtime.Ready(timeout.Token); } catch { ready=false; }
        return new HealthCheckResponse { Status=ready?HealthCheckResponse.Types.ServingStatus.Serving:HealthCheckResponse.Types.ServingStatus.NotServing };
    }
}

