using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace GogCheck.Core;

public static partial class GogSignerMatcher
{
    private const string OrganizationOid = "2.5.4.10";

    // Exact known GOG organization names (normalized: collapsed whitespace, trimmed).
    // Derived from the real GOG certificates tracked in the gogcheck script and verified in Phase 0.
    private static readonly HashSet<string> KnownGogOrganizations = new(StringComparer.OrdinalIgnoreCase)
    {
        "GOG Sp. z o.o.",
        "GOG sp. z o.o",
        "GOG Limited"
    };

    public static bool IsGogCertificate(X509Certificate2? certificate)
    {
        if (certificate is null)
        {
            return false;
        }

        return TryGetOrganization(certificate.SubjectName, out var org) && IsGogOrganization(org);
    }

    public static bool IsGogSubject(string? distinguishedName)
    {
        if (string.IsNullOrWhiteSpace(distinguishedName))
        {
            return false;
        }

        try
        {
            var dn = new X500DistinguishedName(distinguishedName);
            return TryGetOrganization(dn, out var org) && IsGogOrganization(org);
        }
        catch
        {
            // Fail-closed on unparseable distinguished names.
            return false;
        }
    }

    public static bool IsGogOrganization(string? organization)
    {
        if (string.IsNullOrWhiteSpace(organization))
        {
            return false;
        }

        var normalized = NormalizeWhitespace(organization);
        return KnownGogOrganizations.Contains(normalized);
    }

    public static bool TryGetOrganization(X500DistinguishedName? subjectName, out string? organization)
    {
        organization = null;
        if (subjectName is null)
        {
            return false;
        }

        string? found = null;
        foreach (var rdn in subjectName.EnumerateRelativeDistinguishedNames())
        {
            if (!rdn.HasMultipleElements &&
                string.Equals(rdn.GetSingleElementType().Value, OrganizationOid, StringComparison.Ordinal))
            {
                var value = rdn.GetSingleElementValue();
                if (string.IsNullOrWhiteSpace(value))
                {
                    // Empty O= attribute: fail-closed.
                    organization = null;
                    return false;
                }

                if (found is not null && !string.Equals(NormalizeWhitespace(found), NormalizeWhitespace(value), StringComparison.OrdinalIgnoreCase))
                {
                    // Conflicting multiple O= attributes: fail-closed.
                    organization = null;
                    return false;
                }

                found = value;
            }
        }

        if (string.IsNullOrWhiteSpace(found))
        {
            return false;
        }

        organization = found;
        return true;
    }

    private static string NormalizeWhitespace(string value) =>
        MultiWhitespaceRegex().Replace(value.Trim(), " ");

    [GeneratedRegex(@"\s+")]
    private static partial Regex MultiWhitespaceRegex();
}
