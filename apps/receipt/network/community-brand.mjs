// Use the same community name on its public pages and in Ion discovery.
const brand = document.querySelector('[data-community-name]');
if (brand) {
  try {
    const response = await fetch('/.well-known/ion-communities.json');
    if (response.ok) {
      const catalog = await response.json();
      const entry = catalog.schema === 'ion.communities/1' && Array.isArray(catalog.communities)
        && catalog.communities.find(item => item?.slug === 'receipt' && item.interface === 'ion.public-asks/1');
      if (typeof entry?.name === 'string' && entry.name.trim() && entry.name !== 'Receipt') {
        brand.textContent = entry.name.trim().slice(0, 72);
        brand.classList.add('named-community');
      }
    }
  } catch { /* The directory stays usable when the catalog is offline. */ }
}
