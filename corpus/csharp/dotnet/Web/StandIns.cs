// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 24e87e96-4709-4a5d-abdb-7fc0ebeff452
// Created: 2026

// COMPONENT: ForePassCorpusDotnetWebStandIns
// PURPOSE: Stand-ins for ASP.NET, MVC 5, Identity, and token types that .NET 10 lacks, by their real names (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

// The analyzers find a type by its full name. A project that uses the real package resolves to the same names.

using System;

namespace System.Web
{
    public sealed class HttpCookie
    {
        public extern HttpCookie(string name);

        public bool HttpOnly { get; set; }

        public bool Secure { get; set; }
    }
}

namespace System.Web.Configuration
{
    public sealed class HttpRuntimeSection
    {
        public bool EnableHeaderChecking { get; set; }
    }
}

namespace System.Web.UI
{
    public class Page
    {
        public string? ViewStateUserKey { get; set; }

        protected virtual void OnInit(EventArgs e)
        {
        }
    }
}

namespace System.Web.Mvc
{
    public abstract class ActionResult;

    public abstract class Controller;

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class ValidateInputAttribute(bool enableValidation) : Attribute
    {
        public bool EnableValidation { get; } = enableValidation;
    }

    [AttributeUsage(AttributeTargets.Method)]
    public sealed class HttpPostAttribute : Attribute;

    [AttributeUsage(AttributeTargets.Method)]
    public sealed class HttpGetAttribute : Attribute;

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class ValidateAntiForgeryTokenAttribute : Attribute;

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class AuthorizeAttribute : Attribute;

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class OutputCacheAttribute : Attribute
    {
        public int Duration { get; set; }
    }
}

namespace Microsoft.AspNet.Identity
{
    public sealed class PasswordValidator
    {
        public int RequiredLength { get; set; }

        public bool RequireNonLetterOrDigit { get; set; }

        public bool RequireDigit { get; set; }

        public bool RequireLowercase { get; set; }

        public bool RequireUppercase { get; set; }
    }
}

namespace Microsoft.AspNetCore.Http.Internal
{
    // The type that ASP.NET Core 2 gave Response.Cookies. The rules for secure cookies read it alone.
    public abstract class ResponseCookies
    {
        public abstract void Append(string key, string value, Microsoft.AspNetCore.Http.CookieOptions options);
    }
}

namespace Microsoft.IdentityModel.Tokens
{
    public abstract class SecurityToken;

    public delegate bool AudienceValidator(
        System.Collections.Generic.IEnumerable<string> audiences, SecurityToken securityToken,
        TokenValidationParameters validationParameters);

    public sealed class TokenValidationParameters
    {
        public bool RequireExpirationTime { get; set; }

        public bool ValidateAudience { get; set; }

        public bool ValidateIssuer { get; set; }

        public bool ValidateLifetime { get; set; }

        public AudienceValidator? AudienceValidator { get; set; }
    }
}
