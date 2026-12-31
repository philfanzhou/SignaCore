using System.Diagnostics.CodeAnalysis;
using SignaCore.Database.Entity;

namespace SignaCore.Domain.Validators;

public interface IIdentityValidator
{
    Task<ValidationResult> ValidateAsync(ValidationRequest request);
}

public class ValidationRequest
{
    public string? Username { get; set; }
    public string? Password { get; set; }
    public CancellationToken CancellationToken { get; set; }
}

public class ValidationResult
{
    /// <summary>
    /// Whether validation passed.
    /// <para>
    /// The three <see cref="MemberNotNullWhenAttribute"/> annotations hand the guarantees in the
    /// factory method signatures to the compiler: <c>account</c> / <c>authMethod</c> on
    /// <see cref="Success"/> and <c>message</c> on <see cref="Failure"/> are all non-nullable
    /// parameters, and an instance can only be produced by those two methods (every property is
    /// private set). So <see cref="Account"/> and <see cref="AuthMethod"/> are necessarily non-null
    /// in a success branch, and <see cref="ErrorMessage"/> is necessarily non-null in a failure
    /// branch.
    /// </para>
    /// <para>
    /// The same approach as <see cref="Services.GatewayAuthResult"/>: with the invariant written
    /// into the type, no call site has to reach for <c>!</c> or <c>?? "some fallback text"</c> of
    /// its own — sooner or later one of them is forgotten, and the forgotten one becomes a nullable
    /// warning.
    /// </para>
    /// </summary>
    [MemberNotNullWhen(false, nameof(ErrorMessage))]
    [MemberNotNullWhen(true, nameof(Account))]
    [MemberNotNullWhen(true, nameof(AuthMethod))]
    public bool IsSuccess { get; private set; }

    public string? ErrorMessage { get; private set; }

    public AccountEntity? Account { get; private set; }

    public string? AuthMethod { get; private set; }

    /// <summary>
    /// The display name; null is allowed, as it is an optional parameter of <see cref="Success"/>.
    /// </summary>
    public string? DisplayName { get; private set; }

    /// <summary>
    /// The id of the password credential that passed validation. Only <see cref="PasswordValidator"/>
    /// sets it, on success; the browser identity session (<c>EV-01</c>) binds exactly the credential
    /// that passed instead of querying a second time per account. No other grant reads it.
    /// </summary>
    public Guid? PasswordCredentialId { get; private set; }

    public string ErrorCode { get; private set; } = OAuthErrorCodes.InvalidGrant;

    /// <summary>
    /// A login-attempt state change discovered while validating a password.
    /// Validation itself never persists this change: the Host applies it in the same unit of work
    /// as the corresponding login-history row.
    /// </summary>
    public LoginAttemptChange? LoginAttemptChange { get; private set; }

    public static ValidationResult Success(
        AccountEntity account,
        string authMethod,
        string? displayName = null,
        Guid? passwordCredentialId = null) => new()
        {
            IsSuccess = true,
            Account = account,
            AuthMethod = authMethod,
            DisplayName = displayName,
            PasswordCredentialId = passwordCredentialId
        };

    public static ValidationResult Failure(string message, string? errorCode = null) => new()
    {
        IsSuccess = false,
        ErrorMessage = message,
        ErrorCode = errorCode ?? OAuthErrorCodes.InvalidGrant
    };

    internal ValidationResult WithLoginAttemptChange(LoginAttemptChange? change)
    {
        LoginAttemptChange = change;
        return this;
    }

}

public enum LoginAttemptChangeKind
{
    RecordFailure,
    Clear
}

public sealed record LoginAttemptChange(LoginAttemptChangeKind Kind, string Username);
