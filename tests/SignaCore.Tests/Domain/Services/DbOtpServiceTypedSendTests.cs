using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Domain.Services.Sms;
using Xunit;

namespace SignaCore.Tests.Domain.Services;

public sealed class DbOtpServiceTypedSendTests
{
    private const string Phone = "+8613800138000";

    private readonly Guid _appId = Guid.NewGuid();
    private readonly Mock<IOtpRepository> _repository = new();
    private readonly Mock<IUnitOfWork> _unitOfWork = new();
    private readonly Mock<ISmsSender> _sender = new();
    private readonly SmsOptions _options;
    private readonly DbOtpService _service;
    private OtpEntity? _stored;

    public DbOtpServiceTypedSendTests()
    {
        _options = new SmsOptions
        {
            OtpHmacKey = Convert.ToBase64String(Enumerable.Range(1, 32).Select(value => (byte)value).ToArray()),
            MinSendIntervalSeconds = 60,
            MaxSendsPerHour = 5,
            MaxSendsPerDay = 10,
            Profiles = new Dictionary<string, SmsProviderProfile>(StringComparer.OrdinalIgnoreCase)
            {
                ["test"] = new() { Provider = "Test" },
                ["unregistered-provider"] = new() { Provider = "Nobody" }
            }
        };
        _sender.SetupGet(value => value.Provider).Returns("Test");
        _sender.Setup(value => value.SendAsync(
                It.IsAny<SmsProviderProfile>(), It.IsAny<SmsVerificationMessage>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new SmsSendResult("Test", "message-1"));
        _unitOfWork.Setup(value => value.SaveChangesAsync(It.IsAny<CancellationToken>())).ReturnsAsync(1);
        _repository.Setup(value => value.AddAsync(It.IsAny<OtpEntity>(), It.IsAny<CancellationToken>()))
            .Callback<OtpEntity, CancellationToken>((value, _) => _stored = value)
            .Returns(Task.CompletedTask);
        _service = new DbOtpService(_options, NullLogger<DbOtpService>.Instance, _repository.Object,
            _unitOfWork.Object, new SmsSenderResolver([_sender.Object], _options));
    }

    [Fact]
    public async Task Sent_CommitsThePreDeliveryState_CallsTheProvider_AndOnlyStagesSent()
    {
        GivenExisting(null);
        var statuses = new List<OtpStatus>();
        _unitOfWork.Setup(value => value.SaveChangesAsync(It.IsAny<CancellationToken>()))
            .Callback(() => statuses.Add(_stored!.Status))
            .ReturnsAsync(1);

        var outcome = await _service.TrySendAsync(_appId, "13800138000", "test", TestContext.Current.CancellationToken);

        Assert.Equal(OtpSendOutcome.Sent, outcome);
        Assert.Equal([OtpStatus.PendingDelivery], statuses);
        Assert.Equal(OtpStatus.Sent, _stored!.Status);
        Assert.Equal("message-1", _stored.ProviderMessageId);
        VerifyProviderCalls(Times.Once());
    }

    public static TheoryData<string, OtpSendOutcome> Limits => new()
    {
        { "locked", OtpSendOutcome.Locked },
        { "interval", OtpSendOutcome.ResendInterval },
        { "hourly", OtpSendOutcome.HourlyWindow },
        { "daily", OtpSendOutcome.DailyWindow },
        // Lockout precedes every window; the interval precedes both windows.
        { "locked+interval+hourly+daily", OtpSendOutcome.Locked },
        { "interval+hourly+daily", OtpSendOutcome.ResendInterval },
        { "hourly+daily", OtpSendOutcome.HourlyWindow }
    };

    [Theory]
    [MemberData(nameof(Limits))]
    public async Task EachPerPhoneLimit_IsItsOwnOutcome_WithNoWriteAndNoProviderCall(string limits, OtpSendOutcome expected)
    {
        var now = DateTimeOffset.UtcNow;
        var parts = limits.Split('+');
        GivenExisting(new OtpEntity
        {
            AppRegistrationId = _appId,
            Phone = Phone,
            LockoutUntil = parts.Contains("locked") ? now.AddMinutes(5) : DateTimeOffset.UnixEpoch,
            CreatedAt = parts.Contains("interval") ? now : now.AddHours(-2),
            HourWindowStartedAt = parts.Contains("hourly") ? now.AddMinutes(-30) : now.AddHours(-2),
            HourSendCount = parts.Contains("hourly") ? 5 : 1,
            DayWindowStartedAt = now.AddHours(-2),
            DaySendCount = parts.Contains("daily") ? 10 : 1
        });

        var outcome = await _service.TrySendAsync(_appId, Phone, "test", TestContext.Current.CancellationToken);

        Assert.Equal(expected, outcome);
        _unitOfWork.Verify(value => value.SaveChangesAsync(It.IsAny<CancellationToken>()), Times.Never);
        VerifyProviderCalls(Times.Never());
    }

    [Theory]
    [InlineData("missing-profile")]
    [InlineData("unregistered-provider")]
    public async Task AnUnusableProfile_IsProfileMissing_BeforeAnyWrite(string profileKey)
    {
        GivenExisting(null);

        var outcome = await _service.TrySendAsync(_appId, Phone, profileKey, TestContext.Current.CancellationToken);

        Assert.Equal(OtpSendOutcome.ProfileMissing, outcome);
        _repository.Verify(value => value.AddAsync(It.IsAny<OtpEntity>(), It.IsAny<CancellationToken>()), Times.Never);
        _unitOfWork.Verify(value => value.SaveChangesAsync(It.IsAny<CancellationToken>()), Times.Never);
        VerifyProviderCalls(Times.Never());
    }

    [Fact]
    public async Task AConcurrentPreDeliveryWrite_IsResendInterval_WithNoProviderCall()
    {
        GivenExisting(null);
        _unitOfWork.Setup(value => value.SaveChangesAsync(It.IsAny<CancellationToken>()))
            .ThrowsAsync(new DbUpdateException());

        var outcome = await _service.TrySendAsync(_appId, Phone, "test", TestContext.Current.CancellationToken);

        Assert.Equal(OtpSendOutcome.ResendInterval, outcome);
        VerifyProviderCalls(Times.Never());
    }

    [Fact]
    public async Task AProviderRejection_IsProviderFailed_AndCommitsDeliveryFailed()
    {
        GivenExisting(null);
        _sender.Setup(value => value.SendAsync(
                It.IsAny<SmsProviderProfile>(), It.IsAny<SmsVerificationMessage>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new SmsDeliveryRejectedException("Rejected", "provider-internal-detail"));

        var outcome = await _service.TrySendAsync(_appId, Phone, "test", TestContext.Current.CancellationToken);

        Assert.Equal(OtpSendOutcome.ProviderFailed, outcome);
        Assert.Equal(OtpStatus.DeliveryFailed, _stored!.Status);
        _unitOfWork.Verify(value => value.SaveChangesAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        VerifyProviderCalls(Times.Once());
    }

    [Fact]
    public async Task AnyOtherProviderFailure_IsProviderFailed_AndLeavesPendingDelivery()
    {
        GivenExisting(null);
        var failure = new InvalidOperationException("provider-internal-canary");
        _sender.Setup(value => value.SendAsync(
                It.IsAny<SmsProviderProfile>(), It.IsAny<SmsVerificationMessage>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(failure);

        var outcome = await _service.TrySendAsync(_appId, Phone, "test", TestContext.Current.CancellationToken);

        Assert.Equal(OtpSendOutcome.ProviderFailed, outcome);
        Assert.Equal(OtpStatus.PendingDelivery, _stored!.Status);
        _unitOfWork.Verify(value => value.SaveChangesAsync(It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task CallerCancellationDuringTheProviderCall_Propagates()
    {
        using var cancellation = new CancellationTokenSource();
        GivenExisting(null, cancellation.Token);
        _sender.Setup(value => value.SendAsync(
                It.IsAny<SmsProviderProfile>(), It.IsAny<SmsVerificationMessage>(), cancellation.Token))
            .Returns(async () =>
            {
                await cancellation.CancelAsync();
                cancellation.Token.ThrowIfCancellationRequested();
                return new SmsSendResult("Test", "never");
            });

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _service.TrySendAsync(_appId, Phone, "test", cancellation.Token));

        Assert.Equal(cancellation.Token, exception.CancellationToken);
        Assert.Equal(OtpStatus.PendingDelivery, _stored!.Status);
    }

    [Fact]
    public async Task AProviderTimeoutThatIsNotCallerCancellation_IsProviderFailed()
    {
        GivenExisting(null);
        _sender.Setup(value => value.SendAsync(
                It.IsAny<SmsProviderProfile>(), It.IsAny<SmsVerificationMessage>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new TaskCanceledException("provider timeout"));

        var outcome = await _service.TrySendAsync(_appId, Phone, "test", TestContext.Current.CancellationToken);

        Assert.Equal(OtpSendOutcome.ProviderFailed, outcome);
    }

    private void GivenExisting(OtpEntity? existing, CancellationToken? token = null)
    {
        if (token is { } exact)
        {
            _repository.Setup(value => value.GetAsync(_appId, Phone, exact)).ReturnsAsync(existing);
        }
        else
        {
            _repository.Setup(value => value.GetAsync(_appId, Phone, It.IsAny<CancellationToken>())).ReturnsAsync(existing);
        }
    }

    private void VerifyProviderCalls(Times times) =>
        _sender.Verify(value => value.SendAsync(
            It.IsAny<SmsProviderProfile>(), It.IsAny<SmsVerificationMessage>(), It.IsAny<CancellationToken>()), times);
}
