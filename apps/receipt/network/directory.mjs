const list = document.getElementById('communities');

function entrance(community) {
  const link = document.createElement('a');
  link.href = '/networks/' + community.slug + '/';
  link.className = 'network-entrance';
  if (community.slug === 'receipt' && community.name.trim() === 'Receipt') link.classList.add('receipt-landscape');

  const title = document.createElement('h2');
  title.textContent = community.name.trim();
  const description = document.createElement('span');
  description.className = 'network-kind';
  description.textContent = 'Donation requests';
  const arrow = document.createElement('span');
  arrow.className = 'entrance-arrow';
  arrow.setAttribute('aria-hidden', 'true');
  arrow.textContent = '→';
  link.append(title, description, arrow);
  return link;
}

try {
  const response = await fetch('/.well-known/ion-communities.json');
  if (!response.ok) throw Error();
  const catalog = await response.json();
  if (catalog.schema !== 'ion.communities/1' || !Array.isArray(catalog.communities)) throw Error();

  const entries = catalog.communities.slice(0, 40).filter(community =>
    community?.interface === 'ion.public-asks/1' && typeof community.slug === 'string' &&
    /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(community.slug) && typeof community.name === 'string' && community.name.trim()
  );
  list.replaceChildren(...entries.map(entrance));
  if (!entries.length) list.textContent = 'No communities listed yet.';
} catch {
  list.textContent = 'The community directory is unavailable. Reload to try again.';
}
