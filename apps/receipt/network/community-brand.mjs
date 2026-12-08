// Use the same community name on its public pages and in Ion discovery.
const brand = document.querySelector('[data-community-name]');
if (brand) {
  try {
    const response = await fetch('/.well-known/ion-communities.json');
    if (response.ok) {
      const catalog = await response.json();
      const entry = catalog.schema === 'ion.communities/1' && Array.isArray(catalog.communities)
        && catalog.communities.find(item => item?.slug === 'receipt' && item.interface === 'ion.public-asks/1');
      const name = typeof entry?.name === 'string' ? entry.name.trim() : '';
      if (name === 'Receipt') document.querySelector('.network-masthead')?.classList.add('receipt-landscape');
      else if (name) {
        brand.textContent = name.slice(0, 72);
        brand.classList.add('named-community');
      }
    }
  } catch { /* The directory stays usable when the catalog is offline. */ }
}
