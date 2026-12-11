/// QRACFrameOps: the EIP-8141 and EIP-7851 instructions a QRAC account needs, for Solidity code that cannot emit them
/// (the spec's canonical paymaster uses the same pattern: a Yul helper reached through DELEGATECALL).
///
///   calldata = op (32 bytes) || arguments (32 bytes each)
///   op 0  TXPARAM(param)                -> 32-byte result         call it with STATICCALL
///   op 1  HASCLAIM(verifier, key, msg)  -> 32-byte 0 or 1         call it with STATICCALL
///   op 2  APPROVE(scope)                -> ends the call frame    only useful through DELEGATECALL from the account:
///                                                                 APPROVE reverts unless ADDRESS is the frame's target
///   op 3  SETSELFDELEGATE(delegate)     -> ends the call frame    only useful through DELEGATECALL from a delegated
///                                                                 account (EIP-7851): it updates ADDRESS only, and
///                                                                 halts unless ADDRESS holds a delegation indicator
///
/// No storage, no calls, no SELFDESTRUCT, no owner. The opcode bytes below are those of EIP-8141 at EIPs commit
/// 4ac9c0fd (TXPARAM 0xb0, HASCLAIM 0xb4, APPROVE 0xaa) and EIP-7851 at 7620737a (SETSELFDELEGATE 0xa7); if the live
/// client uses other numbers, change the verbatim bytes and deploy a new helper (the tests replace them to check the
/// stack order on a local EVM).
object "QRACFrameOps" {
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
                if iszero(eq(calldatasize(), 128)) { revert(0, 0) }
                // HASCLAIM takes verifier (top of the stack), key, msg
                mstore(0, verbatim_3i_1o(hex"b4", calldataload(32), calldataload(64), calldataload(96)))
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
