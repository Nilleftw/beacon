export const passwordPolicyMessage=code=>({
 PASSWORD_BLOCKED:'Choose a less common or less predictable password. A unique passphrase works well.',
 PASSWORD_INVALID:'Use 16–1024 characters; a password cannot be blank.',
 PASSWORD_POLICY_UNAVAILABLE:'Password screening is unavailable. Try again or contact your administrator.',
})[code]??'';
