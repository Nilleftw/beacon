# Beacon agent instructions

These project-wide requirements apply to all contributors and coding agents, including Codex and Dot. Follow the [Beacon design specification](STYLE_GUIDE.md) and [contribution guidelines](CONTRIBUTING.md) as well as this policy.

## UI Content & Information Density Policy

**Beacon is an information-dense operational tool, not a documentation website.**

Users already process large amounts of technical information. The interface must reduce cognitive load, not add to it.

**Preserve information; reduce the amount of text users must read to find and understand it.** For example, limited coverage must still be explained clearly, but use structured, contextual details rather than several paragraphs in an expanded table row. Present information where it is needed.

### Core principle

**If a form requires more text to explain than the form itself contains, redesign the form.**

Every visible sentence must justify its existence.

### Mandatory rules

1. **No unnecessary explanations.** Do not add introductory paragraphs, descriptive subtitles, or helper text by default.
2. **Labels should be self-explanatory.** If a control requires an explanation, improve its label, grouping, or interaction first.
3. **No redundant information.** Never repeat information already communicated by headings, labels, values, statuses, or surrounding context.
4. **Prioritize scanning over reading.** Users should understand a view's purpose and available actions within seconds.
5. **Use progressive disclosure.** Keep advanced explanations, technical details, and secondary information out of the default view. Make them accessible when needed.
6. **Information density matters.** Avoid excessive vertical spacing, multi-line descriptions, and oversized table cells. Prefer compact, structured layouts.
7. **No AI-generated filler.** Avoid generic explanations of what a feature does, why it is useful, or how users might benefit from it.
8. **Preserve essential information.** Security implications, limitations, errors, and important consequences must remain clear. Conciseness must never create ambiguity.

### UI copy limits

- Page or section description: Prefer none. Maximum one short sentence when essential.
- Field helper text: Only when the label cannot reasonably communicate the requirement.
- Tooltips: Brief, factual, and contextual.
- Empty states: One short explanation and an actionable next step.
- Tables: Display relevant data, not paragraphs describing the data.
- Settings: Prefer clear labels, sensible defaults, and appropriate grouping over explanatory text.

### Required review process

Before introducing any UI text, ask:

- Can this text be removed without losing essential information?
- Is the information already communicated elsewhere?
- Could a better label or interaction eliminate the need for it?
- Does it help the user make a decision or complete an action?

If the text fails these checks, remove it or redesign the interaction.

**Do not solve usability problems by adding more text.**

Apply these rules to all future development and UI reviews. Do not perform a mass rewrite of existing UI copy without a separate, deliberate review.

## Carbon verification requirements

- Use IBM's [Carbon Component Checklist](https://www.carbondesignsystem.com/getting-started/contributing/component-checklist) as the authoritative component quality checklist. Check the installed Carbon variant, its actual use in Beacon, and every affected shared use. Record findings with the applicable criterion and evidence; distinguish pass, fail, not applicable, and not verified.
- Use [IBM Equal Access Accessibility Checker](https://github.com/IBMa/equal-access) in the existing browser tests for applicable default and interactive states. Keep report evidence, test keyboard/manual accessibility separately, and do not claim complete accessibility from automated results. Use the documented telemetry opt-out and local synthetic test data; never reduce application security to make an audit run.
- Apply the [UI component contract](docs/UI_COMPONENT_CONTRACT.md) and [rendered review checklist](docs/DESKTOP_UI_VERIFICATION.md) to the live UI, not just component source. Check the information-density policy independently; passing a technical check does not prove that the interaction is understandable.
- Follow the [Carbon UX audit plan](docs/CARBON_UX_AUDIT_PLAN.md) for whole-product reviews. Do not invent a composite UX score or substitute an unvalidated AI rating for established criteria. No changes to approved tokens, component behavior, or existing UI copy beyond separately approved scope.
