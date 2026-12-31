namespace SignaCore.Database.Entity;

public class RefreshTokenEntity
{
    public Guid Id { get; set; }

    public Guid AccountId { get; set; }

    /// <summary>
    /// Versioned one-way digest of the bearer token. The raw token is returned to the client once
    /// and must never be persisted.
    /// </summary>
    public string TokenValue { get; set; } = string.Empty;

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public bool IsRevoked { get; set; }

    public string AppId { get; set; } = string.Empty;

    /// <summary>Every family root names itself. A child also references its immediate parent.</summary>
    public Guid FamilyId { get; set; }

    public Guid? ParentId { get; set; }

    public Guid IdentitySessionId { get; set; }

    public string Scope { get; set; } = string.Empty;

    public DateTimeOffset AuthTime { get; set; }

    /// <summary>Rotation preserves consumed members as replay evidence.</summary>
    public DateTimeOffset? ConsumedAt { get; set; }
}
