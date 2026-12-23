using GogCheck.Core;
using Xunit;

namespace GogCheck.Core.Tests;

public sealed class GogSignerMatcherTests
{
    [Theory]
    [InlineData("CN=GOG Sp. z o.o., O=GOG Sp. z o.o., L=Warsaw, C=PL")]
    [InlineData("CN=GOG Sp. z o.o., O=GOG Sp. z o.o., L=Warszawa, S=Mazowieckie, C=PL")]
    [InlineData("CN=GOG  sp. z o.o, O=GOG  sp. z o.o, L=WARSZAWA, S=MAZOWIECKIE, C=PL")]
    [InlineData("CN=GOG  sp. z o.o, O=GOG  sp. z o.o, L=WARSZAWA, C=PL")]
    [InlineData("CN=GOG Limited, O=GOG Limited, L=Nicosia, C=CY")]
    [InlineData("CN=GOG Limited, O=GOG Limited, L=Larnaca, C=CY")]
    public void IsGogSubject_KnownGogSubjects_ReturnsTrue(string subject)
    {
        Assert.True(GogSignerMatcher.IsGogSubject(subject));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US")]
    // Issue #21 anti-spoofing: O=GOG in CN/OU/other attributes must NOT match.
    [InlineData("CN=O=GOG Sp. z o.o., O=Evil Corp, C=US")]
    [InlineData("CN=Fake, OU=O=GOG Limited, O=Evil Corp, C=US")]
    [InlineData("CN=GOG Sp. z o.o., O=Evil Corp, C=PL")]
    [InlineData("CN=\"O=GOG Sp. z o.o., fake\", O=Attacker, C=US")]
    // Substring/prefix spoofing on O= must NOT match exact organization names.
    [InlineData("CN=Fake, O=GOGGLE, C=US")]
    [InlineData("CN=Fake, O=GOG Corp, C=US")]
    [InlineData("CN=Fake, O=GOG Sp. z o.o. Fake, C=PL")]
    [InlineData("CN=Fake, O=NOT GOG Sp. z o.o., C=PL")]
    [InlineData("CN=Fake, O=GOG Limited Evil, C=CY")]
    // No O= attribute at all.
    [InlineData("CN=GOG Sp. z o.o., L=Warsaw, C=PL")]
    // Escaped comma inside organization value.
    [InlineData("CN=Fake, O=GOG Sp. z o.o.\\, Evil, C=PL")]
    // Conflicting multiple O= attributes must fail closed.
    [InlineData("CN=Fake, O=GOG Sp. z o.o., O=Evil Corp, C=PL")]
    // Unparseable DN must fail closed.
    [InlineData("not a valid distinguished name ===")]
    public void IsGogSubject_NonGogOrSpoofedSubjects_ReturnsFalse(string? subject)
    {
        Assert.False(GogSignerMatcher.IsGogSubject(subject));
    }

    [Theory]
    [InlineData("GOG Sp. z o.o.", true)]
    [InlineData("GOG  sp. z o.o", true)]
    [InlineData("  GOG\tLimited  ", true)]
    [InlineData("GOG Limited.", false)]
    [InlineData("GOG", false)]
    [InlineData("GOG Games", false)]
    public void IsGogOrganization_MatchesExactNormalizedValues(string organization, bool expected)
    {
        Assert.Equal(expected, GogSignerMatcher.IsGogOrganization(organization));
    }
}
