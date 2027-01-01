// Reject duplicate object keys (including escaped aliases) before consuming JSON.
// JSON.parse owns syntax checking. The linear walk only tracks container and key boundaries.
export function parseReviewJSON(source) {
  const value = JSON.parse(source);
  const stack = [];
  for (let i=0; i<source.length; i++) {
    const c=source[i];
    if (c==='{' || c==='[') {
      if (stack.length >= 32) throw new TypeError('Review too deeply nested');
      stack.push(c==='{' ? new Set() : null);
    } else if (c==='}' || c===']') stack.pop();
    else if (c==='"') {
      const start=i;
      while (++i<source.length && source[i]!=='"') {
        if (source[i]==='\\') i++;
      }
      let next=i+1;
      while (/\s/.test(source[next] ?? '')) next++;
      if (source[next]===':') {
        const key=JSON.parse(source.slice(start,i+1));
        const keys=stack.at(-1);
        if (!keys || keys.has(key)) throw new TypeError('Duplicate key');
        keys.add(key);
      }
    }
  }
  return value;
}
