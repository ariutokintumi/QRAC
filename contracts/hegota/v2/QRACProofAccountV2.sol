// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACFrameOpsClientV2} from "./QRACFrameOpsClientV2.sol";
import {QRACProofAccountCoreV2} from "./QRACProofAccountCoreV2.sol";

/// @title QRAC proof account V2, network build (EIP-8141 as of EIPs master d2bd6d42 with PR 12932, planned for
///        hegota-devnet-1; DRAFT, not deployed)
/// @notice A new account at its own address: QRACProofAccountCoreV2 with the instructions reached through
///         QRACFrameOpsV2. The constructor installs the first key, an LMS key tree (56 bytes) or a 40-byte leanSPHINCS
///         public key, either from nonce 0, and fixes for good the hash length its LMS keys sign (32 or 40 bytes; 40
///         recommended), which also applies if a leanSPHINCS account later rotates to LMS. A leanSPHINCS claim fits the
///         public mempool's validation limit; an LMS claim does not (see QRACProofAccountCoreV2).
contract QRACProofAccountV2 is QRACFrameOpsClientV2 {
    constructor(address lmsClaimVerifier_, address frameOps_, bytes memory initialPublicKey, uint8 lmsClaimBytes_)
        QRACProofAccountCoreV2(lmsClaimVerifier_)
        QRACFrameOpsClientV2(frameOps_)
    {
        _setLmsClaimBytes(lmsClaimBytes_);
        if (initialPublicKey.length == LEAN_KEY_BYTES) {
            _installLean(initialPublicKey, 0);
        } else {
            _checkNewTree(initialPublicKey);
            _install(initialPublicKey, 0);
        }
    }
}
