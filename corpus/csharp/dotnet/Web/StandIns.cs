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
    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class HttpCookie
    {
        // ruleid: dotnet:CS0824 here-ruleid: dotnet:RCS1181
        public extern HttpCookie(string name);

        public bool HttpOnly { get; set; }

        public bool Secure { get; set; }
    }
}

namespace System.Web.Configuration
{
    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class HttpRuntimeSection
    {
        public bool EnableHeaderChecking { get; set; }
    }
}

namespace System.Web.UI
{
    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public class Page
    {
        // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
        public string? ViewStateUserKey { get; set; }

        protected virtual void OnInit(EventArgs e)
        {
        }
    }
}

namespace System.Web.Mvc
{
    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public abstract class ActionResult;

    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public abstract class Controller;

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    // ruleid: dotnet:RCS1060, dotnet:RCS1223
    public sealed class ValidateInputAttribute(bool enableValidation) : Attribute
    {
        public bool EnableValidation { get; } = enableValidation;
    }

    [AttributeUsage(AttributeTargets.Method)]
    // ruleid: dotnet:RCS1060, dotnet:RCS1223
    public sealed class HttpPostAttribute : Attribute;

    [AttributeUsage(AttributeTargets.Method)]
    // ruleid: dotnet:RCS1060, dotnet:RCS1223
    public sealed class HttpGetAttribute : Attribute;

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    // ruleid: dotnet:RCS1060, dotnet:RCS1223
    public sealed class ValidateAntiForgeryTokenAttribute : Attribute;

    // MVC's AuthorizeAttribute is an authorization filter, which SCS0012 reads (#546). here-ruleid: dotnet:RCS1181
    // The analyzer also looks up each attribute that its config excludes, and it throws when one is missing (#549).
    // ruleid: dotnet:CA1018, dotnet:RCS1060, dotnet:RCS1203, dotnet:RCS1223
    public sealed class ChildActionOnlyAttribute : Attribute;

    // ruleid: dotnet:CA1018, dotnet:RCS1060, dotnet:RCS1203, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class RequireHttpsAttribute : Attribute;

    // ruleid: dotnet:CA1040, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public interface IAuthorizationFilter;

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    // ruleid: dotnet:RCS1060, dotnet:RCS1223
    public sealed class AuthorizeAttribute : Attribute, IAuthorizationFilter;

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    // ruleid: dotnet:RCS1060, dotnet:RCS1223
    public sealed class OutputCacheAttribute : Attribute
    {
        public int Duration { get; set; }
    }
}

namespace Microsoft.AspNet.Identity
{
    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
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
    // ASP.NET Core 2's type of Response.Cookies, which the cookie rules read. here-ruleid: dotnet:RCS1181
    // ruleid: dotnet:RCS1060
    public abstract class ResponseCookies
    {
        public abstract void Append(string key, string value, Microsoft.AspNetCore.Http.CookieOptions options);
    }
}

namespace Microsoft.IdentityModel.Tokens
{
    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public abstract class SecurityToken;

    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public delegate bool AudienceValidator(
        System.Collections.Generic.IEnumerable<string> audiences, SecurityToken securityToken,
        TokenValidationParameters validationParameters);

    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class TokenValidationParameters
    {
        public bool RequireExpirationTime { get; set; }

        public bool ValidateAudience { get; set; }

        public bool ValidateIssuer { get; set; }

        public bool ValidateLifetime { get; set; }

        // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
        public AudienceValidator? AudienceValidator { get; set; }
    }
}
