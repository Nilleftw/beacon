// Display server-assessed ownership without replacing the stored assignment used by writes.
export const effectiveTeam=asset=>Object.hasOwn(asset,'effective_team')
 ?asset.effective_team??null:asset.responsible_team??null;

export const effectiveTeamName=asset=>effectiveTeam(asset)||'Unassigned';

export const deviceTeamLabel=effectiveTeamName;

export const inheritedTeamChoice=asset=>!Object.hasOwn(asset,'customer_team')?'Unassigned':
 asset.customer_team?'Follow customer team: '+asset.customer_team:'Follow customer team (unassigned)';
