const list=document.getElementById('communities');
try {
  const response=await fetch('/.well-known/ion-communities.json');
  if(!response.ok) throw Error();
  const data=await response.json();
  if(data.schema!=='ion.communities/1'||!Array.isArray(data.communities)) throw Error();
  list.replaceChildren();
  for(const community of data.communities.slice(0,40)) {
    if(community?.interface!=='ion.public-asks/1' || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(community.slug) || typeof community.name!=='string') continue;
    const link=document.createElement('a');
    link.href='/networks/'+community.slug+'/'; link.textContent=community.name;
    const h=document.createElement('h2');h.append(link);list.append(h);
  }
  if(!list.childElementCount) list.textContent='No communities listed yet.';
} catch {list.textContent='The community directory is unavailable. Reload to try again.';}
