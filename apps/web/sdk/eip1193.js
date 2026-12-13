// An EIP-1193 provider over a QRAC account (relay profile), so a dApp talks to it as to any wallet:
//
//   eth_requestAccounts, eth_accounts   the QRAC account's address
//   eth_chainId                          the account's chain
//   eth_sendTransaction                  one call, LMS-signed by the account and delivered by `signer` (who pays gas)
//   wallet_sendCalls (EIP-5792)          several calls, all or nothing, in one signed action
//   wallet_getCallsStatus                the status of such a batch
//   wallet_getCapabilities               atomic batches: supported
//   personal_sign, eth_sign*, eth_signTypedData*   refused (4200): a QRAC account has no ECDSA key, and the Sepolia
//                                        account does not implement ERC-1271
//   anything else                        read methods, forwarded to `provider`
//
// Every send goes through relayAccount.send: the journal reservation, the chain checks and the self-verification happen
// there. `confirm(request)` (optional, async, returns true to go ahead) is the place for a wallet's own approval screen.
// announceProvider() makes it discoverable through EIP-6963.

import { getAddress, toBeHex, toQuantity } from './eth.js';

const UNSUPPORTED = new Set(['personal_sign', 'eth_sign', 'eth_signTypedData', 'eth_signTypedData_v3',
  'eth_signTypedData_v4', 'eth_signTransaction', 'wallet_addEthereumChain', 'wallet_switchEthereumChain']);

export class ProviderRpcError extends Error {
  constructor(code, message, data) {
    super(message);
    this.code = code;
    if (data !== undefined) this.data = data;
  }
}

function toCall(tx) {
  if (!tx || typeof tx !== 'object' || !tx.to) throw new ProviderRpcError(-32602, 'a call needs a `to` address (deploying contracts is not supported)');
  return { target: getAddress(tx.to), value: BigInt(tx.value ?? 0), data: tx.data ?? tx.input ?? '0x', checkReturn: false };
}

/**
 * provider: an ethers Provider for reads; account: relayAccount(...) (attached); signer: the ethers Signer that
 * delivers and pays gas; confirm: optional async (request) => boolean.
 */
export function qracProvider({ account, signer, provider, chainId, confirm = async () => true }) {
  const listeners = new Map();
  const batches = new Map();
  const emit = (event, ...args) => (listeners.get(event) || []).forEach((fn) => { try { fn(...args); } catch { /* listener */ } });

  async function address() {
    const a = await account.record();
    if (!a?.address) throw new ProviderRpcError(4100, 'the QRAC account is not attached yet');
    return getAddress(a.address);
  }

  async function checkFrom(from) {
    if (from && getAddress(from) !== (await address())) throw new ProviderRpcError(4100, `${from} is not this QRAC account`);
  }

  async function sendCalls(calls, request) {
    if (!(await confirm(request))) throw new ProviderRpcError(4001, 'rejected');
    try {
      return await account.send(signer, calls, { summary: `${request.method}: ${calls.length} call(s)` });
    } catch (e) {
      if (e instanceof ProviderRpcError) throw e;
      throw new ProviderRpcError(-32603, e?.message || String(e));
    }
  }

  async function request({ method, params = [] }) {
    switch (method) {
      case 'eth_requestAccounts':
      case 'eth_accounts':
        return [await address()];
      case 'eth_chainId':
        return toQuantity(BigInt(chainId));
      case 'net_version':
        return String(chainId);
      case 'eth_sendTransaction': {
        const [tx] = params;
        await checkFrom(tx?.from);
        const { receipt } = await sendCalls([toCall(tx)], { method, params });
        return receipt.hash;
      }
      case 'wallet_getCapabilities':
        return { [toBeHex(BigInt(chainId))]: { atomic: { status: 'supported' }, atomicBatch: { supported: true } } };
      case 'wallet_sendCalls': {
        const [req] = params;
        await checkFrom(req?.from);
        if (req?.chainId != null && BigInt(req.chainId) !== BigInt(chainId)) throw new ProviderRpcError(5710, 'another chain');
        if (!Array.isArray(req?.calls) || !req.calls.length) throw new ProviderRpcError(-32602, 'no calls');
        const { receipt } = await sendCalls(req.calls.map(toCall), { method, params });
        const id = receipt.hash;
        batches.set(id, receipt);
        return { id };
      }
      case 'wallet_getCallsStatus': {
        const [id] = params;
        const receipt = batches.get(id) || (await provider.getTransactionReceipt(id));
        if (!receipt) return { version: '2.0.0', id, chainId: toQuantity(BigInt(chainId)), status: 100, atomic: true };
        return {
          version: '2.0.0', id, chainId: toQuantity(BigInt(chainId)), atomic: true,
          status: receipt.status === 1 ? 200 : 500,
          receipts: [{ status: toQuantity(receipt.status), blockHash: receipt.blockHash, blockNumber: toQuantity(receipt.blockNumber),
            gasUsed: toQuantity(receipt.gasUsed), transactionHash: receipt.hash, logs: receipt.logs }],
        };
      }
      default:
        if (UNSUPPORTED.has(method)) {
          throw new ProviderRpcError(4200, `${method} is not supported: a QRAC account has no ECDSA key and signs only its own actions`);
        }
        return provider.send(method, params);
    }
  }

  return {
    isQrac: true,
    request,
    on(event, fn) { listeners.set(event, [...(listeners.get(event) || []), fn]); return this; },
    removeListener(event, fn) { listeners.set(event, (listeners.get(event) || []).filter((f) => f !== fn)); return this; },
    /** Tell listeners the account changed (for example after another account was attached). */
    async accountsChanged() { emit('accountsChanged', [await address()]); },
  };
}

const ICON = 'data:image/svg+xml;base64,' + btoa('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
  + '<rect width="32" height="32" rx="6" fill="#111"/><text x="16" y="21" font-size="12" text-anchor="middle" '
  + 'font-family="sans-serif" fill="#fff">QR</text></svg>');

/** Make the provider discoverable by dApps (EIP-6963). Returns a function that stops announcing it. */
export function announceProvider(provider, { name = 'QRAC.me', rdns = 'me.qrac', icon = ICON, uuid } = {}) {
  const target = globalThis.window;
  if (!target?.dispatchEvent) throw new Error('EIP-6963 needs a browser window');
  const info = Object.freeze({ uuid: uuid ?? globalThis.crypto.randomUUID(), name, icon, rdns });
  const detail = Object.freeze({ info, provider });
  const announce = () => target.dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail }));
  target.addEventListener('eip6963:requestProvider', announce);
  announce();
  return () => target.removeEventListener('eip6963:requestProvider', announce);
}
