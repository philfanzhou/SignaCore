namespace SignaCore.Database.Entity;

/// <summary>
/// Directed source and target for access-token delegation.
/// </summary>
public sealed class AppExchangeTrustEntity
{
    public Guid Id { get; set; }

    /// <summary>Target application.</summary>
    public Guid AppRegistrationId { get; set; }

    /// <summary>Source application.</summary>
    public Guid SourceAppRegistrationId { get; set; }

    /// <summary>Administrator who added the edge.</summary>
    public Guid? ApprovedBy { get; set; }

    /// <summary>Independent approval for access-token delegation. Existing edges start disabled.</summary>
    public bool AllowDelegation { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
}
