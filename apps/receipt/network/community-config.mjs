// A community file contains public enrollment and hosting details only.
export function communitySettings(input) {
  const name = input.name?.trim();
  if (typeof name !== 'string' || name.length < 1 || name.length > 72 || /\p{C}/u.test(name)) throw Error('Enter a community name of up to 72 characters.');
  const identity = input.identity?.trim() || '';
  const key = input.key?.trim() || '';
  if ((identity || key) && ![identity,key].every(v => /^[a-f0-9]{64}$/.test(v))) throw Error('Use both public values from the reviewer’s Ion identity.');
  const host = input.host?.trim().toLowerCase() || '';
  const database = input.database?.trim().toLowerCase() || '';
  if (host || database) {
    if (!host || host.length > 240 || !host.includes('.') || !host.split('.').every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) || !/[a-z]$/.test(host) || host === 'ion.coherence.ngo') throw Error('Enter a dedicated hostname you control.');
    if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(database)) throw Error('Enter the ID of your own Cloudflare D1 database.');
    if (!identity) throw Error('Choose a reviewer before preparing a public site.');
  }
  return {schema:'receipt.community/1',name,identity,key,host,database};
}
export function readSettings(data) {
  if (data?.schema !== 'receipt.community/1') throw Error('Choose a Receipt community settings file.');
  return communitySettings(data);
}
export function namedCatalog(catalog,name) {
  return !name ? catalog : {...catalog,communities:catalog.communities.map(c=>c.slug === 'receipt' ? {...c,name} : c)};
}
export function hostingConfig(settings) {
  const s=readSettings(settings);
  if(!s.host || !s.database || !s.identity) throw Error('Choose public hosting in the setup page and save those settings first.');
  const id=s.database.replaceAll('-','');
  return {name:'receipt-'+id.slice(0,12),main:'network/worker.mjs',compatibility_date:'2026-11-01',
    workers_dev:false,preview_urls:false,routes:[{pattern:s.host,custom_domain:true}],
    vars:{RECEIPT_COMMUNITY_NAME:s.name,RECEIPT_REVIEWER_ID:s.identity,RECEIPT_REVIEWER_KEY:s.key},
    d1_databases:[{binding:'ASKS',database_id:s.database}],
    ratelimits:[{name:'SUBMISSIONS',namespace_id:String(parseInt(id.slice(0,7),16)+1),simple:{limit:8,period:60}}],
    assets:{directory:'./public',binding:'ASSETS',not_found_handling:'404-page',run_worker_first:['/','/receipt/source.zip','/receipt/downloads/*','/.well-known/ion-communities.json','/networks/receipt/api/*']}};
}

export function releaseDownload(pathname) {
  // The standalone starter kit does not contain another copy of itself or the Mac build.
  if (pathname === '/receipt/source.zip' || /^\/receipt\/downloads\/(?:ion-community-client-\d+\.\d+\.\d+-macos-(?:arm64|x86_64)\.zip|ion-receipt-source\.tar\.gz)$/.test(pathname)) return 'https://ion.coherence.ngo'+pathname;
  return null;
}
