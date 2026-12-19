/// QRACFrameOpsV2: the EIP-8141 and EIP-7851 instructions a QRAC account needs, for Solidity code that cannot emit them,
/// in the form EIP-8141 takes after EIPs PRs 12931 and 12958 (master d2bd6d42, 18 Dec 2026; planned for hegota-devnet-1):
/// HASCLAIM reads a whole claim from memory, and TXPARAM no longer gives the signature hash (a zero msg in the claim
/// stands for it). The hegota-devnet-0 helper (../QRACFrameOps.yul) is unchanged.
///
///   calldata = op (32 bytes) || arguments
///   op 0  TXPARAM(param)                  param: 32 bytes         -> 32-byte result         call it with STATICCALL
///   op 1  HASCLAIM(verifier, claim)       verifier: 32 bytes,     -> 32-byte 0 or 1         call it with STATICCALL
///                                         claim: the rest (66 to 130 bytes: k || m || key || msg, as in a PROOF frame)
///   op 2  APPROVE(scope)                  scope: 32 bytes         -> ends the call frame    only useful through
///                                                                    DELEGATECALL from the account (APPROVE reverts
///                                                                    unless ADDRESS is the frame's target)
///   op 3  SETSELFDELEGATE(delegate)       delegate: 32 bytes      -> ends the call frame    only useful through
///                                                                    DELEGATECALL from a delegated account (EIP-7851)
///
/// Called directly as a frame target, op 2 would approve for the helper's own address: harmless while it holds no ETH
/// and nothing trusts its address. No storage, no calls, no SELFDESTRUCT, no owner.
///
/// Opcode bytes as in EIP-8141 master d2bd6d42 (TXPARAM 0xb0, HASCLAIM 0xb4, APPROVE 0xaa) and EIP-7851 d108f5a9
/// (SETSELFDELEGATE 0xa7, provisional); if the live client uses other numbers, change the verbatim bytes and deploy a
/// new helper (the tests replace them to check the stack order on a local EVM).
object "QRACFrameOpsV2" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            switch calldataload(0)
            case 0 {
                if iszero(eq(calldatasize(), 64)) { revert(0, 0) }
                mstore(0, verbatim_1i_1o(hex"b0", calldataload(32)))
                return(0, 32)
            }
            case 1 {
                let len := sub(calldatasize(), 64)
                if or(lt(calldatasize(), 130), gt(len, 130)) { revert(0, 0) }
                calldatacopy(0, 64, len)
                // HASCLAIM takes verifier (top of the stack), offset, length; the claim is memory [0, len)
                let found := verbatim_3i_1o(hex"b4", calldataload(32), 0, len)
                mstore(0, found)
                return(0, 32)
            }
            case 2 {
                if iszero(eq(calldatasize(), 64)) { revert(0, 0) }
                // APPROVE takes offset (top of the stack), length, scope, and ends this call frame like RETURN
                verbatim_3i_0o(hex"aa", 0, 0, calldataload(32))
                revert(0, 0)
            }
            case 3 {
                if iszero(eq(calldatasize(), 64)) { revert(0, 0) }
                // SETSELFDELEGATE takes the delegate (low 160 bits) and ends this call frame like RETURN
                verbatim_1i_0o(hex"a7", calldataload(32))
                revert(0, 0)
            }
            default { revert(0, 0) }
        }
    }
}
