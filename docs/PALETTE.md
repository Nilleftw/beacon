# Beacon color reference and legacy palette provenance

The current Beacon web app uses Carbon Gray 100 and White themes, stock Carbon
interaction and layer tokens, and the [approved shared advisory tags](#approved-beacon-advisory-tags--2026-12-22).
The Olympic Blue/Gemini values below are retained for the legacy frontend and
its generated contrast report; they are not instructions to replace Carbon
tokens in Beacon. The advisory tag section is current across both frontends.

Historical token baseline: Olympic Blue retained; Gemini Dark Mode severity update, 2026-11-30. See [design authority](../STYLE_GUIDE.md) for layout and [rendered verification](DESKTOP_UI_VERIFICATION.md) for test guidance.

**Security information should be more colorful than the interface itself.**

## 1. Identity and provenance

The original neutral foundation was inspired by Sanzo Wada's *A Dictionary of Color Combinations*, No. 069 — Warm Gray and Black. The owner selected Olympic Blue (#3B83BD) as the new identity. The functional primary fill is slightly lighter in Dark Mode for contrast; Light Mode uses a darker blue and white button text. These are custom Beacon values, not IBM palette colors.

References: [Sanzo Colors](https://sanzocolors.com/colors) and
[Chromony: Warm Gray and Black](https://www.chromony.com/en/combinations/warm-gray-black/).
The latter corroborates the digital values. These are digital interpretations
of printed colors, not independent measurements of original inks. The No. 069
identity follows the owner's supplied specification; no original book scan was
independently verified.

The owner reports evaluating 18 palettes from six LLMs. Research inputs included
Wada for identity, Gemini's Russet & Graphite for neutral surfaces, ChatGPT's Warm
Graphite for color architecture, Particle-1 for restrained accent use,
and Claude Sonnet 5.5 for accessibility/state considerations. This is design
provenance, not independent evidence of usability or accessibility compliance.

Dark Mode is primary. Black/charcoal/neutral gray dominate; Olympic Blue is the sole primary interaction accent. Existing neutral surfaces are unchanged. Severity uses Gemini Russet & Graphite reference hues with accessible foreground variants. Operational status tokens retain the Olympic Blue baseline values. No secondary brand accent, hue-tinted panels,
gradients or decorative color. Surface hierarchy follows luminance. The 95/5
neutral-to-interactive/semantic distribution is a heuristic governed by the
style guide, not a requirement that limits security emphasis.

## 2. Canonical tokens

This JSON block is the legacy frontend numeric token definition. The
verification script reads it directly. For the current web app, use the
installed Carbon theme tokens and shared advisory tag styles instead of
copying legacy numeric values.

```json
{
  "dark": {
    "identity": {
      "black": "#111314",
      "olympic-blue": "#3B83BD"
    },
    "surfaces": {
      "background": "#111314",
      "layer-sidebar": "#1A1A1B",
      "layer-01": "#1C1C1E",
      "layer-02": "#252528",
      "layer-hover": "#2C2C30",
      "layer-selected": "#303030",
      "layer-selected-hover": "#353535"
    },
    "text": {
      "primary": "#ECECEF",
      "secondary": "#9FA0A8",
      "on-accent": "#111314",
      "link": "#75B5E5",
      "link-hover": "#9ACCF1"
    },
    "interaction": {
      "accent-primary": "#4089C2",
      "accent-hover": "#5299D2",
      "accent-pressed": "#3F87C1",
      "focus": "#ECECEF",
      "focus-offset": "#111314",
      "selection-marker": "#5299D2"
    },
    "borders": {
      "subtle": "#38383D",
      "functional": "#828282"
    },
    "severity": {
      "critical": "#FF6D7D",
      "high": "#F98035",
      "medium": "#D4AC3A",
      "low": "#56ADE8",
      "informational": "#9EA3AB",
      "none": "#9FA0A8",
      "unscored": "#9FA0A8"
    },
    "status": {
      "success": "#65C987",
      "resolved": "#65C987",
      "available": "#65C987",
      "warning": "#E6CB48",
      "degraded": "#E6CB48",
      "error": "#F88C83",
      "unavailable": "#F88C83",
      "unknown": "#A5A9A9"
    }
  },
  "light": {
    "identity": {
      "olympic-blue": "#3B83BD"
    },
    "surfaces": {
      "background": "#F0F0F0",
      "surface": "#FFFFFF",
      "surface-subtle": "#F5F5F5",
      "conservative-selected": "#E5E5E5"
    },
    "text": {
      "primary": "#000000",
      "secondary": "#505050",
      "on-accent": "#FFFFFF",
      "link": "#1C5D91",
      "link-hover": "#19486F"
    },
    "interaction": {
      "accent-primary": "#23669E",
      "accent-hover": "#1D5786",
      "accent-pressed": "#19486F",
      "selection-marker": "#23669E",
      "focus": "#000000",
      "focus-offset": "#FFFFFF"
    },
    "borders": {
      "subtle": "#D2D2D2",
      "functional": "#757575"
    },
    "severity": {
      "critical": "#991B1B",
      "high": "#A64B00",
      "medium": "#795E00",
      "low": "#525B61",
      "informational": "#405D7A",
      "none": "#596269",
      "unscored": "#505050"
    },
    "status": {
      "success": "#226B3A",
      "resolved": "#226B3A",
      "available": "#226B3A",
      "warning": "#795E00",
      "degraded": "#795E00",
      "error": "#B42318",
      "unavailable": "#B42318",
      "unknown": "#525B61"
    }
  }
}
```

None/Unscored add explicit neutral presentation roles using the approved
secondary-text value; they do not create new source severities or alter scores.
Runtime severity foregrounds are adapted from the reference palette below. Shared hex values do not
merge semantic tokens. Do not use an interface accent as a severity/status alias.

## 3. Application contract

| Component | Treatment |
|---|---|
| Background/sidebar/content | Respective neutral layer tokens |
| Table rows/headers | Layer 01 / Layer 02; detailed anatomy in STYLE_GUIDE.md |
| Primary action | Accent fill with on-accent text; hover/pressed fill variants |
| Secondary/utility action | Neutral/outlined; functional border when identification depends on it |
| Navigation | Neutral; independent blue selection marker and text emphasis for current destination |
| Selected row | Selected layer plus explicit indicator; selected-hover when hovered |
| Links | Independent blue link and link-hover tokens, underlined or otherwise recognizable without color |
| Focus | 2px light focus outline separated by a 2px focus-offset gap |
| Security labels/icons/counts | Independent semantic foregrounds with explicit labels |
| Ordinary summaries/trend charts | Neutral or primary accent; no new chart feature implied |
| Severity charts, if present | Same labeled semantic mapping as operational views |

Use semantic foregrounds on the listed neutral surfaces, not repeated saturated
filled severity badges. This specification does not approve semantic filled or
translucent badge backgrounds; introduce and verify their resolved pairs before
use. Functional borders/icons use their own passing foreground tokens. Subtle
borders are decorative only and cannot identify a required input boundary.

The pressed accent is a button fill, not general link/foreground text. Link
hover uses link-hover, not button hover; pressed links retain the default link color with a
non-color interaction cue. Do not apply accent-pressed to text on selected layers.
Active navigation/selection indicators use selection-marker, not button fill.

The focus gap uses focus-offset between filled button and outer ring. It must be
actually rendered as a separating band, not a transparent outline offset over the
same light fill. The outline is tested against the gap and neutral outer surface;
button labels use on-accent in every fill state. Exact focus geometry/clipping
remains a rendered acceptance check.

Decorative separators and disabled controls are exempt from normal enabled
boundary contrast rules; their ratios are still reported. Disabled styling uses
secondary text on neutral layers with actual disabled semantics. Disabled data
or status must not be confused with unknown or unavailable evidence. No opacity
is approved for operational text or enabled controls by these color checks.

## 4. Semantic meanings and distinct missing/zero states

| Meaning | Token family | Required interpretation |
|---|---|---|
| Critical / High / Medium / Low | Corresponding severity token | Source-defined vulnerability severity; Low is steel blue in Dark Mode, neutral gray in Light Mode, never green |
| Informational | severity.informational | Source explicitly informational; not a substitute for missing severity or source None |
| None | severity.none | Explicit source None/zero severity, not absent score; preserve original score/version |
| Unscored | severity.unscored | Severity/score not supplied or usable; not zero and not automatically Informational |
| Unknown applicability | status.unknown | Applicability cannot be established; not a severity rating or safety result |
| Affected applicability | status.error | Explicitly affected; display applicability separately from source severity |
| Vendor not affected | Neutral primary/secondary | Evidence-specific finding result; no blanket safe/available interpretation |
| Unavailable assessment | status.unknown with explicit unavailable wording | Missing assessment; distinct from an unavailable service |
| Success / Available / Resolved | Their separate green status tokens | Completed operation / service availability / analyst workflow, respectively |
| Warning / Degraded | Their separate warning tokens | Attention / impaired service; not a severity reassignment |
| Error / Unavailable | Their separate error tokens | Failed operation / unavailable service, respectively |
| Investigating / Planned | Neutral labeled workflow | No new categorical accent |
| Accepted risk | status.warning, explicit workflow label | Recorded exception, never safe green |
| Stale / recheck pending | status.warning, exact state wording | Prior evidence awaiting refresh; distinct from an unknown current result |

Preserve separate labels for None, Unknown and Unscored even where neutral values
are shared. Shared luminance between neutral roles means
context, shape/underline/icon and labels must communicate their different roles.
Availability is green, not informational blue. Resolved does not assert patching.
Information, exposure, applicability and analyst decisions never replace each other.

## 5. Theme scope and verification

Both themes define independent blue interaction and severity tokens. Existing Light Mode surfaces, component geometry and legacy state/workflow badge treatments are retained. The Light Mode conservative-selected swatch (#E5E5E5) is a deliberately darker test background than the existing neutral selected mix; it is not a new CSS surface. Light Mode severity badges retain their solid fills with white text. No broader Light Mode redesign is implied.

[CONTRAST_REPORT.md](CONTRAST_REPORT.md) is generated by
`python3 docs/check_design_contrast.py --write`; verify it without mutation using
`python3 docs/check_design_contrast.py --check`.

The report covers all seven surfaces in default/hover/selected contexts, text,
links, semantic foregrounds/icons, functional borders, primary button states,
focus ring/gap, plus conservative Light Mode surfaces and white severity labels. Text checks use 4.5:1,
including text that could qualify as large; non-text checks use 3:1. Compare
unrounded values. Decorative separators are not treated as essential boundaries.

Small contrast margins require exact token use without opacity. The report checks palette pairs, not every legacy badge or browser-rendered state. Automated pair checks do not prove full WCAG compliance,
color-vision robustness or screen-reader usability. No independent color-vision
simulation or user test is claimed. Actual rendered review remains mandatory.

References: [WCAG 2.2](https://www.w3.org/TR/WCAG22/),
[text contrast](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html),
[non-text contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html).

## Severity update — 2026-11-30

Only Dark Mode severity changes in this update. Olympic Blue, neutral surfaces,
Light Mode and operational/workflow statuses remain unchanged from `2e2cdfc`.
Independent semantic tokens may now have different values; shared meaning is
never inferred from color equality. Unknown is not None or Unscored.

| Severity | Gemini reference | Accessible foreground |
|---|---|---|
| Critical | `#E04F5F` | `#FF6D7D` |
| High | `#E27838` | `#F98035` |
| Medium | `#D4AC3A` | `#D4AC3A` |
| Low | `#5C9FD1` | `#56ADE8` |
| Informational | `#8D929C` | `#9EA3AB` |

After rendered review, the owner approved more saturated Critical, High and Low
foregrounds to preserve the clarity of Gemini's Russet & Graphite reference.
Medium and Informational are unchanged. The new foregrounds meet 4.5:1 against
all documented dark surfaces; Critical has a narrow margin (4.52:1 on selected
hover). Do not apply opacity to severity foregrounds. Original references are
visual inputs, not permitted text tokens. Runtime checks require at least 4.5:1.
Low is steel blue; Informational is neutral gray. Labels and distinct severity
icons carry meaning independently of color. Similarity to the interaction blue
requires rendered review; contrast alone does not establish distinguishability.

Selection surfaces were neutralized during rendered review on 2026-11-30:
selected `#303030`, selected hover `#353535`. These are interface states;
blue markers and explicit selection styling continue to convey selection.

### Historical FortiWatch pilot: Critical and CISA KEV (superseded by the approved Beacon advisory tags below)

In the pilot advisory views, the Critical diamond and its detail-card accent use Carbon's `support-error`, matching the CISA KEV accent. The Critical label remains neutral and regular weight. The filled red Carbon tag identifies CISA KEV, not severity, and is shared by the desktop table columns and the advisory detail card. This is a presentation change only.


### Approved Beacon advisory tags — 2026-12-22

The advisory severity pill replaces the icon-only treatment in Beacon advisory
views. Critical uses Carbon red, Low cyan, Unscored gray; High uses IBM
orange-70/orange-20 and Medium yellow-70/yellow-20 (background/foreground in
G100, reversed in White). The explicit label and numeric score remain visible.
These two custom fills are approved exceptions using IBM palette tokens.
CISA KEV uses the stock cool-gray medium Carbon tag with a 16px Security icon
and visible label KEV. The full name and assessment distinction remain
available to assistive technology. Not listed and Unavailable stay neutral
and distinct. This is presentation only, not a change to assessment logic.

Use the shared `frontend/src/AdvisoryTags.tsx` components and
`frontend/src/advisory-tags.scss` for KEV and advisory severity across
all frontends. Do not copy their markup, color mappings or tokens into views.
