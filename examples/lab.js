// Local lab sample for static scanning demos. Candidates only —
// a sink here is not a confirmed vulnerability without runtime proof.
const params = new URLSearchParams(location.search);
const name = params.get('name');
document.getElementById('greeting').innerHTML = name;          // source -> sink (variable flow)
document.getElementById('safe').textContent = name;            // safe sink
const stored = localStorage.getItem('bio');
document.getElementById('bio').innerHTML = DOMPurify.sanitize(stored); // sanitized
eval(location.hash.slice(1));                                  // same-line source -> sink
