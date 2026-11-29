using System.Globalization;
using ArMoney.Assistant.Domain;
using Wire=ArMoney.Assistant.Rpc.V1;
namespace ArMoney.Assistant.Adapters.Rpc;

public static class AssistantRpcMapping
{
    public static Wire.Answer Encode(Answer answer)
    {
        var result=new Wire.Answer { Reply=answer.Reply, Outcome=answer.Outcome switch {
            "answered"=>Wire.Outcome.Answered,"insufficient_evidence"=>Wire.Outcome.InsufficientEvidence,
            "empty_history"=>Wire.Outcome.EmptyHistory,"conflicting_evidence"=>Wire.Outcome.ConflictingEvidence,_=>throw new UnavailableException() }, Facts=new Wire.Facts() };
        foreach(var citation in answer.Citations) result.Citations.Add(new Wire.Citation { DocumentId=citation.DocumentId,Version=citation.Version,Section=citation.Section,Excerpt=citation.Excerpt });
        if(answer.Facts.Wallets is not null)
        {
            result.Facts.Wallets=new Wire.WalletFacts();
            foreach(var wallet in answer.Facts.Wallets)
            {
                if(wallet.Currency!="AED" || wallet.BalanceMinor<0) throw new UnavailableException();
                result.Facts.Wallets.Wallets.Add(new Wire.Wallet { WalletId=wallet.WalletId,Currency=Wire.Currency.Aed,BalanceMinor=wallet.BalanceMinor });
            }
        }
        if(answer.Facts.LastTransaction is {} payment)
        {
            if(payment.Currency!="AED" || payment.AmountMinor<=0) throw new UnavailableException();
            result.Facts.LastTransaction=new Wire.Transaction { Id=payment.Id,CreatedAt=payment.CreatedAt.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz",CultureInfo.InvariantCulture),Currency=Wire.Currency.Aed,AmountMinor=payment.AmountMinor,
                Direction=payment.Direction switch { "incoming"=>Wire.Direction.Incoming,"outgoing"=>Wire.Direction.Outgoing,_=>throw new UnavailableException() },
                Status=payment.Status switch { "PENDING"=>Wire.TransactionStatus.Pending,"COMPLETED"=>Wire.TransactionStatus.Completed,"REJECTED"=>Wire.TransactionStatus.Rejected,_=>throw new UnavailableException() } };
        }
        foreach(var provenance in answer.Provenance) result.Provenance.Add(new Wire.Provenance {
            Source=provenance.Source switch { "wallet-service"=>Wire.Source.WalletService,"payment-service"=>Wire.Source.PaymentService,"policy-index"=>Wire.Source.PolicyIndex,_=>throw new UnavailableException() },
            FetchedAt=provenance.FetchedAt.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz",CultureInfo.InvariantCulture),Scope=provenance.Scope });
        return result;
    }
}
