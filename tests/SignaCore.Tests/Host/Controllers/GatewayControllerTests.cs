using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Domain.Models;
using SignaCore.Domain.Services;
using SignaCore.Host.Http;
using SignaCore.Host.Controllers;
using SignaCore.Host.Models;
using Xunit;

namespace SignaCore.Tests.Host.Controllers;

public class GatewayControllerTests : IDisposable
{
    private readonly IdentityDbContext _dbContext;
    private readonly UserQueryService _userQueryService;
    private readonly GatewayController _controller;
    private readonly Mock<IAppRegistrationRepository> _appRepoMock;

    public GatewayControllerTests()
    {
        var options = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;
        _dbContext = new IdentityDbContext(options);
        _userQueryService = new UserQueryService(_dbContext);

        _appRepoMock = new Mock<IAppRegistrationRepository>();
        _controller = new GatewayController(NullLogger<GatewayController>.Instance);
        var httpContext = new DefaultHttpContext();
        httpContext.Connection.RemoteIpAddress = IPAddress.Parse("127.0.0.1");
        httpContext.Request.IsHttps = true;
        _controller.ControllerContext = new ControllerContext { HttpContext = httpContext };
    }

    public void Dispose()
    {
        _dbContext.Dispose();
    }

    private void SetGatewayHeaders(string? appId, string? appSecret)
    {
        _controller.HttpContext.Request.Headers.Remove(IdentityHeaders.AppId);
        _controller.HttpContext.Request.Headers.Remove(IdentityHeaders.AppSecret);
        if (appId != null)
        {
            _controller.HttpContext.Request.Headers[IdentityHeaders.AppId] = appId;
        }
        if (appSecret != null)
        {
            _controller.HttpContext.Request.Headers[IdentityHeaders.AppSecret] = appSecret;
        }
    }

    private void RegisterValidApp(string appId = "testapp", string appSecret = "testsecret")
    {
        var app = new AppRegistrationEntity
        {
            Id = Guid.NewGuid(),
            AppId = appId,
            AppSecretHash = BCrypt.Net.BCrypt.HashPassword(appSecret),
            AppName = "Test App",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow
        };
        _appRepoMock
            .Setup(r => r.GetByAppIdAsync(appId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(app);
    }

    private AccountEntity SeedAccount(string? nickname = null, string? remark = null, bool isActive = true)
    {
        var account = new AccountEntity
        {
            Id = Guid.NewGuid(),
            Nickname = nickname,
            Remark = remark,
            IsActive = isActive,
            CreatedAt = DateTimeOffset.UtcNow
        };
        _dbContext.Accounts.Add(account);
        _dbContext.SaveChanges();
        return account;
    }

    private void SeedPasswordCredential(Guid accountId, string username)
    {
        _dbContext.PasswordCredentials.Add(new PasswordCredentialEntity
        {
            Id = Guid.NewGuid(),
            AccountId = accountId,
            Username = username,
            PasswordHash = "hash",
            CreatedAt = DateTimeOffset.UtcNow
        });
        _dbContext.SaveChanges();
    }

    private void SeedSmsLogin(Guid accountId, string phone)
    {
        _dbContext.UserLogins.Add(new UserLoginEntity
        {
            Id = Guid.NewGuid(),
            AccountId = accountId,
            ProviderName = IdentityConstants.AuthMethodSms,
            ProviderUserId = phone
        });
        _dbContext.SaveChanges();
    }

    [Fact]
    public async Task SearchUsers_WithoutAppIdHeader_Returns401()
    {
        SetGatewayHeaders(null, "secret");

        var result = await _controller.SearchUsers(null, null, null, null, _userQueryService, CreateValidationService());

        var status = Assert.IsType<ObjectResult>(result);
        Assert.Equal(StatusCodes.Status401Unauthorized, status.StatusCode);
        var err = Assert.IsType<ErrorResponse>(status.Value);
        Assert.Contains("Missing gateway credentials", err.Message);
    }

    [Fact]
    public async Task SearchUsers_WithoutAppSecretHeader_Returns401()
    {
        SetGatewayHeaders("app", null);

        var result = await _controller.SearchUsers(null, null, null, null, _userQueryService, CreateValidationService());

        var status = Assert.IsType<ObjectResult>(result);
        Assert.Equal(StatusCodes.Status401Unauthorized, status.StatusCode);
    }

    [Fact]
    public async Task SearchUsers_WithInvalidCredentials_Returns401()
    {
        SetGatewayHeaders("wrongapp", "wrongsecret");
        // No app registered, so validation will fail

        var result = await _controller.SearchUsers(null, null, null, null, _userQueryService, CreateValidationService());

        var status = Assert.IsType<ObjectResult>(result);
        Assert.Equal(StatusCodes.Status401Unauthorized, status.StatusCode);
    }

    [Fact]
    public async Task SearchUsers_WithValidCredentials_ReturnsPagedResults()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        var acc1 = SeedAccount(nickname: "Alice");
        SeedAccount(nickname: "Bob");
        SeedPasswordCredential(acc1.Id, "alice123");

        var result = await _controller.SearchUsers(null, null, null, null, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var response = Assert.IsType<PagedResponse<UserListItemResponse>>(ok.Value);
        Assert.Equal(2, response.Total);
        Assert.Equal(2, response.Items.Count);
        Assert.Equal(1, response.Page);
        Assert.Equal(20, response.PageSize);
    }

    [Fact]
    public async Task SearchUsers_PassesActionTokenToFallbackValidationAndQuery()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        using var cancellation = new CancellationTokenSource();
        var queryService = new Mock<IUserQueryService>();
        queryService
            .Setup(service => service.SearchUsersAsync(
                null,
                null,
                1,
                20,
                cancellation.Token))
            .ReturnsAsync((new List<UserListItemResponse>(), 0));

        await _controller.SearchUsers(
            null,
            null,
            null,
            null,
            queryService.Object,
            CreateValidationService(),
            cancellation.Token);

        _appRepoMock.Verify(
            repository => repository.GetByAppIdAsync("testapp", cancellation.Token),
            Times.Once);
        queryService.VerifyAll();
    }

    [Fact]
    public async Task SearchUsers_WithUsernameFilter_ReturnsMatchingAccounts()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        var acc1 = SeedAccount(nickname: "Alice");
        var acc2 = SeedAccount(nickname: "Bob");
        SeedPasswordCredential(acc1.Id, "alice123");
        SeedPasswordCredential(acc2.Id, "bob456");

        var result = await _controller.SearchUsers("alice", null, null, null, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var response = Assert.IsType<PagedResponse<UserListItemResponse>>(ok.Value);
        Assert.Equal(1, response.Total);
        Assert.Equal("alice123", response.Items[0].Username);
    }

    [Fact]
    public async Task SearchUsers_WithPhoneFilter_ReturnsMatchingAccounts()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        var acc1 = SeedAccount();
        var acc2 = SeedAccount();
        SeedSmsLogin(acc1.Id, "13800000001");
        SeedSmsLogin(acc2.Id, "13900000002");

        var result = await _controller.SearchUsers(null, "138", null, null, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var response = Assert.IsType<PagedResponse<UserListItemResponse>>(ok.Value);
        Assert.Equal(1, response.Total);
        Assert.Contains("138", response.Items[0].Phone);
    }

    [Fact]
    public async Task SearchUsers_WithCustomPageSize_AppliesPaging()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        for (var i = 0; i < 5; i++)
        {
            SeedAccount(nickname: $"User{i}");
        }

        var result = await _controller.SearchUsers(null, null, 1, 2, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var response = Assert.IsType<PagedResponse<UserListItemResponse>>(ok.Value);
        Assert.Equal(5, response.Total);
        Assert.Equal(2, response.Items.Count);
        Assert.Equal(2, response.PageSize);
    }

    [Fact]
    public async Task SearchUsers_WithInvalidPage_DefaultsToOne()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        SeedAccount();

        var result = await _controller.SearchUsers(null, null, -1, 10, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var response = Assert.IsType<PagedResponse<UserListItemResponse>>(ok.Value);
        Assert.Equal(1, response.Page);
    }

    [Fact]
    public async Task SearchUsers_WithInvalidPageSize_DefaultsTo20()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        SeedAccount();

        var result = await _controller.SearchUsers(null, null, 1, -5, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var response = Assert.IsType<PagedResponse<UserListItemResponse>>(ok.Value);
        Assert.Equal(20, response.PageSize);
    }

    [Fact]
    public async Task SearchUsers_PageSizeCappedAt100()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        SeedAccount();

        var result = await _controller.SearchUsers(null, null, 1, 500, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var response = Assert.IsType<PagedResponse<UserListItemResponse>>(ok.Value);
        Assert.Equal(100, response.PageSize);
    }

    [Fact]
    public async Task GetUsersByIds_WithoutCredentials_Returns401()
    {
        SetGatewayHeaders(null, null);

        var result = await _controller.GetUsersByIds(new List<string> { Guid.NewGuid().ToString() }, _userQueryService, CreateValidationService());

        var status = Assert.IsType<ObjectResult>(result);
        Assert.Equal(StatusCodes.Status401Unauthorized, status.StatusCode);
    }

    [Fact]
    public async Task GetUsersByIds_WithNullList_ReturnsEmptyList()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();

        var result = await _controller.GetUsersByIds(null, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var list = Assert.IsType<List<UserListItemResponse>>(ok.Value);
        Assert.Empty(list);
    }

    [Fact]
    public async Task GetUsersByIds_WithEmptyList_ReturnsEmptyList()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();

        var result = await _controller.GetUsersByIds(new List<string>(), _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var list = Assert.IsType<List<UserListItemResponse>>(ok.Value);
        Assert.Empty(list);
    }

    [Fact]
    public async Task GetUsersByIds_WithInvalidGuids_ReturnsEmptyList()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();

        var result = await _controller.GetUsersByIds(new List<string> { "not-a-guid", "also-bad" }, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var list = Assert.IsType<List<UserListItemResponse>>(ok.Value);
        Assert.Empty(list);
    }

    [Fact]
    public async Task GetUsersByIds_WithValidIds_ReturnsMatchingUsersInOrder()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        var acc1 = SeedAccount(nickname: "Alice");
        var acc2 = SeedAccount(nickname: "Bob");
        SeedPasswordCredential(acc1.Id, "alice");
        SeedPasswordCredential(acc2.Id, "bob");

        var ids = new List<string> { acc2.Id.ToString(), acc1.Id.ToString() };
        var result = await _controller.GetUsersByIds(ids, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var list = Assert.IsType<List<UserListItemResponse>>(ok.Value);
        Assert.Equal(2, list.Count);
        // Order should match input order
        Assert.Equal(acc2.Id.ToString(), list[0].UserId);
        Assert.Equal(acc1.Id.ToString(), list[1].UserId);
    }

    [Fact]
    public async Task GetUsersByIds_PassesActionTokenToFallbackValidationAndQuery()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        using var cancellation = new CancellationTokenSource();
        var userIds = new List<string> { Guid.NewGuid().ToString() };
        var queryService = new Mock<IUserQueryService>();
        queryService
            .Setup(service => service.GetUsersByIdsAsync(userIds, cancellation.Token))
            .ReturnsAsync(new List<UserListItemResponse>());

        await _controller.GetUsersByIds(
            userIds,
            queryService.Object,
            CreateValidationService(),
            cancellation.Token);

        _appRepoMock.Verify(
            repository => repository.GetByAppIdAsync("testapp", cancellation.Token),
            Times.Once);
        queryService.VerifyAll();
    }

    [Fact]
    public async Task GetUsersByIds_WithDuplicateIds_ReturnsUniqueUsers()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        var acc1 = SeedAccount(nickname: "Alice");

        var ids = new List<string> { acc1.Id.ToString(), acc1.Id.ToString(), acc1.Id.ToString() };
        var result = await _controller.GetUsersByIds(ids, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var list = Assert.IsType<List<UserListItemResponse>>(ok.Value);
        Assert.Single(list);
    }

    [Fact]
    public async Task GetUsersByIds_WithWhitespaceIds_FiltersThemOut()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        var acc1 = SeedAccount(nickname: "Alice");

        var ids = new List<string> { "  ", acc1.Id.ToString(), "" };
        var result = await _controller.GetUsersByIds(ids, _userQueryService, CreateValidationService());

        var ok = Assert.IsType<OkObjectResult>(result);
        var list = Assert.IsType<List<UserListItemResponse>>(ok.Value);
        Assert.Single(list);
    }

    [Fact]
    public async Task GetUsersByIds_WithMoreThanTheConfiguredMaximum_ReturnsBadRequestWithoutQuerying()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        var ids = Enumerable.Range(0, IdentityConstants.MaxGatewayBatchUserIds + 1)
            .Select(_ => Guid.NewGuid().ToString())
            .ToList();
        var queryService = new Mock<IUserQueryService>(MockBehavior.Strict);

        var result = await _controller.GetUsersByIds(
            ids, queryService.Object, CreateValidationService(),
            TestContext.Current.CancellationToken);

        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        var error = Assert.IsType<ErrorResponse>(badRequest.Value);
        Assert.Contains(IdentityConstants.MaxGatewayBatchUserIds.ToString(), error.Message, StringComparison.Ordinal);
        queryService.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetUsersByIds_AtTheConfiguredMaximum_IsStillAccepted()
    {
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();
        var ids = Enumerable.Range(0, IdentityConstants.MaxGatewayBatchUserIds)
            .Select(_ => Guid.NewGuid().ToString())
            .ToList();
        var queryService = new Mock<IUserQueryService>();
        queryService
            .Setup(service => service.GetUsersByIdsAsync(ids, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<UserListItemResponse>());

        var result = await _controller.GetUsersByIds(
            ids, queryService.Object, CreateValidationService(),
            TestContext.Current.CancellationToken);

        Assert.IsType<OkObjectResult>(result);
        queryService.Verify(
            service => service.GetUsersByIdsAsync(ids, It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Theory]
    [InlineData(SmsLoginMode.Disabled, false)]
    [InlineData(SmsLoginMode.ManualApproval, true)]
    [InlineData(SmsLoginMode.AutoProvision, true)]
    public void GetAuthCapabilities_ReflectsTheValidatedApplicationsSmsMode(SmsLoginMode mode, bool smsLoginEnabled)
    {
        _controller.HttpContext.Items[IdentityHeaders.ValidatedApp] = new AppRegistrationEntity
        {
            Id = Guid.NewGuid(),
            AppId = "testapp",
            AppName = "Test App",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            SmsLoginMode = mode,
            // No provider profile: permitted methods do not depend on SMS delivery being configured.
            SmsProfileKey = null
        };

        var result = _controller.GetAuthCapabilities();

        var ok = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<GatewayAuthCapabilitiesResponse>(ok.Value);
        Assert.True(response.PasswordEnabled);
        Assert.Equal(smsLoginEnabled, response.SmsLoginEnabled);
        Assert.Equal("no-store", _controller.Response.Headers.CacheControl.ToString());
        // The read is answered from the validated registration alone: no repository lookup.
        _appRepoMock.VerifyNoOtherCalls();
    }

    [Fact]
    public void GetAuthCapabilities_WithoutAValidatedApplication_FailsClosed()
    {
        // Gateway headers alone never select an application for this action; only the
        // authentication handler's validated registration does.
        SetGatewayHeaders("testapp", "testsecret");
        RegisterValidApp();

        Assert.Throws<InvalidOperationException>(() => _controller.GetAuthCapabilities());
        _appRepoMock.Verify(
            repository => repository.GetByAppIdAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    private GatewayValidationService CreateValidationService()
    {
        return new GatewayValidationService(_appRepoMock.Object);
    }
}
