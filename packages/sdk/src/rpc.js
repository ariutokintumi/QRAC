// A small JSON-RPC client over fetch, for the frame-transaction profiles. It keeps the node's own error object
// (e.rpc = { code, message, data }), which the signing rules need: "already known" and a rejection mean different things,
// and a node error must never be confused with no answer at all (the bytes may be out there).
//
//   const rpc = httpRpc('https://rpc.daisugi-devnet-0.ethpandaops.io');
//   await rpc('eth_blockNumber');                     // one call
//   await rpc.batch([['eth_getCode', [a, 'latest']]]) // several calls in one request, answers in order
//
// Any function (method, params) => Promise<result> works where the SDK asks for `rpc`; without .batch, calls are sent
// one by one.

const GATEWAY = [429, 502, 503, 504];

/** A JSON-RPC client for `url`. Some relays answer node errors with HTTP 500 and a JSON body: those are node errors. */
export function httpRpc(url, { timeout = 20_000, headers = {} } = {}) {
  async function post(body, ms) {
    let r;
    try {
      r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers },
        body: JSON.stringify(body), signal: AbortSignal.timeout(ms) });
    } catch (e) {
      throw new Error(`the RPC at ${url} is not reachable (${e.message})`);
    }
    let j;
    try {
      j = await r.json();
    } catch {
      throw new Error(`the RPC answered HTTP ${r.status} without JSON`);
    }
    return { status: r.status, j };
  }
  // a gateway or rate limit in front of the node (429, 502, 503, 504) is no verdict of the node, even with a JSON body
  const fail = (err, status) => Object.assign(new Error(err.message || JSON.stringify(err)),
    GATEWAY.includes(status) ? { status } : { rpc: err, status });

  async function rpc(method, params = []) {
    const { status, j } = await post({ jsonrpc: '2.0', id: 1, method, params }, timeout);
    if (j?.error) throw fail(j.error, status);
    if (!j || !('result' in j)) throw new Error('malformed answer from the RPC');
    return j.result;
  }

  rpc.batch = async (calls) => {
    if (!calls.length) return [];
    const { status, j } = await post(calls.map(([method, params = []], id) => ({ jsonrpc: '2.0', id, method, params })), timeout + 10_000);
    if (!Array.isArray(j) || j.length !== calls.length) throw new Error('malformed batch answer from the RPC');
    const out = new Array(calls.length);
    for (const x of j) {
      if (x?.error) throw fail(x.error, status);
      if (!Number.isInteger(x?.id) || x.id < 0 || x.id >= calls.length || !('result' in x)) throw new Error('malformed batch answer from the RPC');
      out[x.id] = x.result;
    }
    return out;
  };
  rpc.url = url;
  return rpc;
}

/** `rpc` as given (a URL or a function), as a client with .batch. */
export function asRpc(rpc) {
  if (typeof rpc === 'string') return httpRpc(rpc);
  if (typeof rpc !== 'function') throw new Error('rpc must be a URL or a function (method, params) => result');
  if (rpc.batch) return rpc;
  const client = (method, params = []) => rpc(method, params);
  client.batch = (calls) => Promise.all(calls.map(([m, p]) => rpc(m, p)));
  return client;
}

/** The node's verdict in an error from this client ('' when there was no answer from the node itself). */
export function verdict(e) {
  return String(e?.rpc?.message || '');
}

/** A readable reason: the node's message and data when there is one. */
export function explain(e) {
  const m = e?.rpc?.message || e?.message || String(e);
  const d = e?.rpc?.data;
  const extra = typeof d === 'string' ? ` (${d.slice(0, 140)})` : d?.message ? ` (${String(d.message).slice(0, 200)})` : '';
  return m + extra;
}
