namespace SignaCore.Database.Entity;

/// <summary>One private challenge and its grant. Only digests of caller-held capabilities are stored.</summary>
public sealed class EmbeddedTransaction
{
    public required string Digest { get; set; }
    public Guid AppId { get; set; }
    public Guid Approval { get; set; }
    public required string Scope { get; set; }
    public required string Nonce { get; set; }
    public required string Challenge { get; set; }
    public required string CloseChallenge { get; set; }
    public string? Step { get; set; }
    public int Attempts { get; set; }
    public string? Code { get; set; }
    public Guid? AccountId { get; set; }
    public Guid? CredentialId { get; set; }
    public string? CredentialVersion { get; set; }
    public string? Phone { get; set; }
    public bool Sms { get; set; }
    public string? Ticket { get; set; }
    public Guid? SourceSessionId { get; set; }
    public Guid? SessionId { get; set; }
    public DateTimeOffset? AuthTime { get; set; }
    public DateTimeOffset Expires { get; set; }
    public DateTimeOffset RetainUntil { get; set; }
    public bool Closed { get; set; }
}

public sealed class EmbeddedApproval
{
    public Guid AppId { get; set; }
    public Guid Version { get; set; }
    public Guid OperatorId { get; set; }
    public DateTimeOffset ApprovedAt { get; set; }
    public required string Reason { get; set; }
    public bool Password { get; set; }
    public bool Sms { get; set; }
}

public sealed class EmbeddedTrust
{
    public Guid SourceId { get; set; }
    public Guid TargetId { get; set; }
}
