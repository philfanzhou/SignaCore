namespace SignaCore.Database.Entity;

/// <summary>Directional permission, independent of refresh-token exchange.</summary>
public sealed class BrowserSessionTrust
{
    public Guid SourceId { get; set; }
    public Guid TargetId { get; set; }
}

/// <summary>Short-lived proof of fresh API authentication. Never stores the bearer value.</summary>
public sealed class BrowserSessionTicket
{
    public required string Digest { get; set; }
    public required string Challenge { get; set; }
    public Guid SourceId { get; set; }
    public Guid AccountId { get; set; }
    public Guid CredentialId { get; set; }
    public bool Sms { get; set; }
    public DateTimeOffset AuthTime { get; set; }
}
