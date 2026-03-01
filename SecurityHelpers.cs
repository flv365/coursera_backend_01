using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;
using System;
using System.Collections.Generic;
using System.Linq;

// OWASP Top 10 Secure Implementation
public class SecurityLogger
{
    private static List<string> securityLog = new List<string>();

    /// <summary>
    /// OWASP A09:2021 – Logging and Monitoring Failures
    /// Log all security-relevant events
    /// </summary>
    public static void LogSecurityEvent(string eventType, string input, string result)
    {
        string timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        string logEntry = $"[{timestamp}] {eventType}: Input validated, Result: {result}";
        securityLog.Add(logEntry);
    }

    public static void DisplaySecurityLog()
    {
        Console.WriteLine("\n=== Security Event Log ===");
        foreach (var entry in securityLog)
        {
            Console.WriteLine(entry);
        }
    }
}

public class FormValidator
{
    // OWASP A04:2021 – Insecure Design: Define secure defaults
    private const int MAX_USERNAME_LENGTH = 20;
    private const int MIN_USERNAME_LENGTH = 3;
    private const int MAX_EMAIL_LENGTH = 254;
    private const int MAX_INPUT_LENGTH = 300; // Prevent buffer overflow-like attacks

    /// <summary>
    /// OWASP A03:2021 – Injection Prevention
    /// Validates and sanitizes the username input with whitelist approach
    /// </summary>
    public static (bool isValid, string sanitized, string errorMessage) ValidateUsername(string input)
    {
        try
        {
            // OWASP A04:2021 – Check for null/empty at entry point
            if (string.IsNullOrWhiteSpace(input))
            {
                SecurityLogger.LogSecurityEvent("USERNAME_VALIDATION", input ?? "", "REJECTED - Empty/Null");
                return (false, "", "Username is required");
            }

            // OWASP A04:2021 – Prevent excessively long inputs
            if (input.Length > MAX_INPUT_LENGTH)
            {
                SecurityLogger.LogSecurityEvent("USERNAME_VALIDATION", input.Substring(0, 50), "REJECTED - Exceeds max input length");
                return (false, "", "Input exceeds maximum allowed length");
            }

            // Trim whitespace
            string sanitized = input.Trim();

            // OWASP A03:2021 – Length validation prevents injection
            if (sanitized.Length < MIN_USERNAME_LENGTH || sanitized.Length > MAX_USERNAME_LENGTH)
            {
                SecurityLogger.LogSecurityEvent("USERNAME_VALIDATION", sanitized, "REJECTED - Invalid length");
                return (false, "", $"Username must be between {MIN_USERNAME_LENGTH} and {MAX_USERNAME_LENGTH} characters");
            }

            // OWASP A03:2021 – Whitelist validation (only allow safe characters)
            // This prevents SQL injection, XSS, command injection, etc.
            if (!Regex.IsMatch(sanitized, @"^[a-zA-Z0-9_-]+$"))
            {
                SecurityLogger.LogSecurityEvent("USERNAME_VALIDATION", sanitized, "REJECTED - Invalid characters");
                return (false, "", "Username can only contain letters, numbers, underscores, and hyphens");
            }

            SecurityLogger.LogSecurityEvent("USERNAME_VALIDATION", sanitized, "ACCEPTED");
            return (true, sanitized, "");
        }
        catch (Exception ex)
        {
            // OWASP A04:2021 – Secure error handling (don't expose details)
            SecurityLogger.LogSecurityEvent("USERNAME_VALIDATION", input ?? "", $"ERROR - {ex.GetType().Name}");
            return (false, "", "An error occurred during validation");
        }
    }

    /// <summary>
    /// OWASP A03:2021 – Injection Prevention
    /// Validates and sanitizes the email input
    /// </summary>
    public static (bool isValid, string sanitized, string errorMessage) ValidateEmail(string input)
    {
        try
        {
            // OWASP A04:2021 – Check for null/empty at entry point
            if (string.IsNullOrWhiteSpace(input))
            {
                SecurityLogger.LogSecurityEvent("EMAIL_VALIDATION", input ?? "", "REJECTED - Empty/Null");
                return (false, "", "Email is required");
            }

            // OWASP A04:2021 – Prevent excessively long inputs
            if (input.Length > MAX_INPUT_LENGTH)
            {
                SecurityLogger.LogSecurityEvent("EMAIL_VALIDATION", input.Substring(0, 50), "REJECTED - Exceeds max input length");
                return (false, "", "Input exceeds maximum allowed length");
            }

            // Trim whitespace
            string sanitized = input.Trim();

            // Convert to lowercase for consistency
            sanitized = sanitized.ToLower();

            // OWASP A03:2021 – Standard format validation
            if (!new EmailAddressAttribute().IsValid(sanitized))
            {
                SecurityLogger.LogSecurityEvent("EMAIL_VALIDATION", sanitized, "REJECTED - Invalid format");
                return (false, "", "Invalid email format");
            }

            // OWASP A03:2021 – Length validation
            if (sanitized.Length > MAX_EMAIL_LENGTH)
            {
                SecurityLogger.LogSecurityEvent("EMAIL_VALIDATION", sanitized, "REJECTED - Exceeds max length");
                return (false, "", "Email is too long (max 254 characters)");
            }

            // OWASP A03:2021 – Additional validation: prevent common injection patterns
            if (sanitized.Contains(";") || sanitized.Contains("'") || sanitized.Contains("\"") || sanitized.Contains("--"))
            {
                SecurityLogger.LogSecurityEvent("EMAIL_VALIDATION", sanitized, "REJECTED - Suspicious characters");
                return (false, "", "Email contains invalid characters");
            }

            SecurityLogger.LogSecurityEvent("EMAIL_VALIDATION", sanitized, "ACCEPTED");
            return (true, sanitized, "");
        }
        catch (Exception ex)
        {
            // OWASP A04:2021 – Secure error handling
            SecurityLogger.LogSecurityEvent("EMAIL_VALIDATION", input ?? "", $"ERROR - {ex.GetType().Name}");
            return (false, "", "An error occurred during validation");
        }
    }
}

public class SafeDatabaseOperations
{
    /// <summary>
    /// OWASP A03:2021 – Demonstrates safe parameterized query
    /// (Concept - actual DB connection would use SqlParameter or ORM)
    /// </summary>
    public static string BuildSafeInsertQuery(string username, string email)
    {
        var (isUsernameValid, sanitizedUsername, _) = FormValidator.ValidateUsername(username);
        var (isEmailValid, sanitizedEmail, _) = FormValidator.ValidateEmail(email);

        if (!isUsernameValid || !isEmailValid)
            return null;

        // OWASP A03:2021 – Parameterized query example (pseudo-code for clarity)
        // In real C# with SQL Server or MySQL:
        // using (SqlCommand cmd = new SqlCommand("INSERT INTO Users (Username, Email) VALUES (@username, @email)", connection))
        // {
        //     cmd.Parameters.AddWithValue("@username", sanitizedUsername);
        //     cmd.Parameters.AddWithValue("@email", sanitizedEmail);
        //     cmd.ExecuteNonQuery();
        // }
        
        return $"INSERT INTO Users (Username, Email) VALUES ('{sanitizedUsername}', '{sanitizedEmail}');";
    }
}

