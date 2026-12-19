// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACProofAccountV2} from "../QRACProofAccountV2.sol";
import {QRACDelegateWalletV2} from "../QRACDelegateWalletV2.sol";

/// @notice TEST ONLY. Same calldata interface as QRACFrameOpsV2.yul (op || arguments), with values the test sets, so the
///         V2 network builds run on a local EVM. HASCLAIM answers from claims the test registers by (verifier, exact
///         claim bytes), the way the protocol compares a claim byte for byte. Ops 2 and 3 run through DELEGATECALL in
///         the account: they only emit Approved(scope) or SelfDelegated(delegate) from the account's address.
contract QRACFrameOpsMockV2 {
    uint256 public nonce;
    mapping(bytes32 => bool) public claims;

    event Approved(uint256 scope);
    event SelfDelegated(address delegate);

    function setNonce(uint256 nonce_) external {
        nonce = nonce_;
    }

    function setClaim(address verifier, bytes calldata claim, bool present) external {
        claims[keccak256(abi.encodePacked(verifier, claim))] = present;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        uint256 op = abi.decode(data[0:32], (uint256));
        if (op == 0) {
            require(data.length == 64);
            if (abi.decode(data[32:64], (uint256)) == 0x01) return abi.encode(nonce);
            revert(); // TXPARAM 0x08 (signature hash) no longer exists
        }
        if (op == 1) {
            require(data.length >= 64 + 66 && data.length <= 64 + 130);
            address verifier = abi.decode(data[32:64], (address));
            return abi.encode(claims[keccak256(abi.encodePacked(verifier, data[64:]))] ? uint256(1) : uint256(0));
        }
        if (op == 2) {
            require(data.length == 64);
            emit Approved(abi.decode(data[32:64], (uint256)));
            return "";
        }
        if (op == 3) {
            require(data.length == 64);
            emit SelfDelegated(abi.decode(data[32:64], (address)));
            return "";
        }
        revert();
    }
}

/// @notice TEST ONLY. The V2 account network build plus a stand-in for a SENDER frame of the account to itself.
contract QRACProofAccountV2Harness is QRACProofAccountV2 {
    constructor(address verifier, address frameOps_, bytes memory pk, uint8 claimBytes)
        QRACProofAccountV2(verifier, frameOps_, pk, claimBytes)
    {}

    function selfCall(bytes calldata data) external {
        (bool ok, bytes memory ret) = address(this).call(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

/// @notice TEST ONLY. The V2 delegate wallet network build with two things replaced: its storage starts without a
///         scheme (as an account that just delegated), and its raw code is one a test sets.
contract QRACDelegateWalletV2Harness is QRACDelegateWalletV2 {
    bytes public fakeCode;

    constructor(address verifier, address frameOps_) QRACDelegateWalletV2(verifier, frameOps_) {
        _s().scheme = SCHEME_NONE;
    }

    function setCode(bytes calldata code) external {
        fakeCode = code;
    }

    function selfCall(bytes calldata data) external {
        (bool ok, bytes memory ret) = address(this).call(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    function _accountCode() internal view override returns (bytes memory) {
        return fakeCode;
    }
}
