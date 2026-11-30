using ContextShield.Core;
namespace ContextShield.Agent;
public record DocumentContext(string? DocumentId, string? Name, string? Path, string? OrganizationLabel, Confidence Confidence, string Evidence);
public interface IDocumentMetadataAdapter { Task<DocumentContext> Resolve(CancellationToken cancellationToken); }
public sealed class UnavailableMicrosoft365Adapter : IDocumentMetadataAdapter {
    public Task<DocumentContext> Resolve(CancellationToken cancellationToken) => Task.FromResult(new DocumentContext(null,null,null,null,Confidence.UNKNOWN,"Authorized Microsoft 365 integration is not configured"));
}
public sealed class DemoOnlyMetadataAdapter : IDocumentMetadataAdapter {
    public Task<DocumentContext> Resolve(CancellationToken cancellationToken) => Task.FromResult(new DocumentContext("DEMO ONLY","Synthetic document",null,"Confidential",Confidence.INFERRED,"DEMO ONLY: simulated metadata; not trusted copy evidence"));
}
// A Word COM ActiveDocument lookup alone cannot establish VERIFIED provenance.
// This release deliberately exposes no API for a browser page to assert trusted labels or paths.
