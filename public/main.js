async function postJSON(url, data) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(data)
  });
  return res.json();
}

async function getJSON(url) {
  const res = await fetch(url, {
    credentials: "include"
  });
  return res.json();
}

function fmtTime(ts) {
  const d = new Date(ts);
  return d.toLocaleString();
}
