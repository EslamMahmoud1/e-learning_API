using e_learning_API.Application.Auth;
using e_learning_API.Infrastructure.Auth;
using e_learning_API.Infrastructure.Persistence;

var tests = new RegistrationTests();
await tests.RegisterCreatesLearnerWithHashedPassword();
await tests.RegisterRejectsDuplicateEmail();

Console.WriteLine("All registration tests passed.");

internal sealed class RegistrationTests
{
    public async Task RegisterCreatesLearnerWithHashedPassword()
    {
        var repository = new InMemoryUserRepository();
        var service = new RegistrationService(repository, new Pbkdf2PasswordHasher());
        var request = new RegisterLearnerRequest("Jane Learner", "Jane@Example.com", "StrongPass123!", "1234567890");

        var response = await service.RegisterAsync(request, CancellationToken.None);
        var storedUser = await repository.FindByEmailAsync("jane@example.com", CancellationToken.None);

        TestAssert.True(response.Success, "Registration should return a successful API response.");
        TestAssert.Equal("Learner account created successfully.", response.Message);
        TestAssert.NotNull(response.Data, "Registration should return created learner data.");
        TestAssert.NotNull(storedUser, "Registration should store the learner account.");
        TestAssert.Equal("Jane Learner", storedUser!.FullName);
        TestAssert.Equal("jane@example.com", storedUser.Email);
        TestAssert.Equal("1234567890", storedUser.PhoneNumber);
        TestAssert.True(storedUser.Roles.Contains("Learner"), "Registered accounts should receive the Learner role.");
        TestAssert.NotEqual("StrongPass123!", storedUser.PasswordHash);
        TestAssert.True(new Pbkdf2PasswordHasher().Verify("StrongPass123!", storedUser.PasswordHash), "Stored password hash should verify the original password.");
    }

    public async Task RegisterRejectsDuplicateEmail()
    {
        var repository = new InMemoryUserRepository();
        var service = new RegistrationService(repository, new Pbkdf2PasswordHasher());
        var request = new RegisterLearnerRequest("Jane Learner", "jane@example.com", "StrongPass123!", null);

        await service.RegisterAsync(request, CancellationToken.None);
        var duplicateResponse = await service.RegisterAsync(request with { FullName = "Other Learner" }, CancellationToken.None);

        TestAssert.False(duplicateResponse.Success, "Duplicate registration should fail.");
        TestAssert.Equal("Email already exists.", duplicateResponse.Message);
        TestAssert.True(duplicateResponse.Errors.Any(error => error.Field == "email"), "Duplicate response should include a field-level email error.");
    }
}

internal static class TestAssert
{
    public static void True(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    public static void False(bool condition, string message)
    {
        True(!condition, message);
    }

    public static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new InvalidOperationException($"Expected '{expected}', got '{actual}'.");
        }
    }

    public static void NotEqual<T>(T unexpected, T actual)
    {
        if (EqualityComparer<T>.Default.Equals(unexpected, actual))
        {
            throw new InvalidOperationException($"Did not expect '{actual}'.");
        }
    }

    public static void NotNull(object? value, string message)
    {
        if (value is null)
        {
            throw new InvalidOperationException(message);
        }
    }
}
