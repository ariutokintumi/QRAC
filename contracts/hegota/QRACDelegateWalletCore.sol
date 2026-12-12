// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACProofAccountCore} from "./QRACProofAccountCore.sol";

/// @title QRAC delegate wallet, core logic (DRAFT for EIP-8141 + EIP-7851, hegota-devnet-0; not deployed)
/// @notice The code an existing EOA delegates to, so that it keeps its address and its funds and moves from its ECDSA
///         key to an LMS key for good. One frame transaction signed by the EOA's ECDSA key does it (EIP-8141, example
///         1c):
///
///           0  PROOF   SECP256K1_VERIFIER    the EOA's signature over the signature hash
///           1  PROOF   QRACLMSClaimVerifier  the new tree's POSSESSION_KEY (1023) over the same signature hash
///           2  VERIFY  the EOA (default code) approves execution and payment on frame 0's claim
///           3  SENDER  the EOA, ATOMIC_BATCH: set-delegate operation to this contract (0xef0101: ECDSA off)
///           4  SENDER  the EOA: initialize(newLmsPublicKey), which already runs this code
///
///         Frames 3 and 4 form an atomic batch: if initialize() fails, the delegation is undone and ECDSA stays on.
///         initialize() only runs when the account calls itself, holds an ECDSA-disabled delegation to this very
///         contract, has no scheme yet, and the transaction carries the possession claim of the new tree. From the next
///         nonce on the account works exactly as a QRACProofAccount (validate, rotateLms, switchToLeanSphincs).
///
///         The ECDSA key is not erased. With EIP-8151 active, ecRecover returns nothing for the account, so a token's
///         permit() and any contract that checks the account's ECDSA signature stop accepting it: move such assets, or
///         withdraw from such contracts, before migrating. Claims at SECP256K1_VERIFIER are still proved for the key,
///         but this wallet never asks for one.
///
///         changeDelegate() moves the account to other wallet code (SETSELFDELEGATE, EIP-7851), only in a SENDER frame
///         the current post-quantum key approved. It is the highest privilege: the new code controls the account.
///
///         An EOA receives NFTs without code; once delegated, safeTransferFrom calls the receiver hooks, so the wallet
///         accepts ERC-721 and ERC-1155 transfers like an EOA did (and answers ERC-165 for them). Like an EOA, it also
///         accepts ETH sent with any calldata (fallback). The locked implementation refuses all of these: what reaches
///         it would be lost.
///
/// @dev    The implementation contract itself is locked (scheme SCHEME_LOCKED in its own storage): it never approves
///         anything and cannot be initialized. Storage of a delegating account lives in the ERC-7201 namespace of
///         QRACProofAccountCore, so nothing an earlier delegation left in other slots is read.
abstract contract QRACDelegateWalletCore is QRACProofAccountCore {
    /// The implementation's own scheme: never a valid account.
    uint8 public constant SCHEME_LOCKED = 255;
    /// This contract's address: the delegate an account must name in its ECDSA-disabled delegation.
    address public immutable implementation;

    error NotInitializable();
    error NotEcdsaDisabled();
    error BadDelegate();
    error NotAnAccount();

    event Initialized(bytes32 keyFingerprint, uint64 epochNonceBase);
    event DelegateChanging(address newDelegate);

    constructor() {
        implementation = address(this);
        _s().scheme = SCHEME_LOCKED;
    }

    /// @notice Set up a delegating account from the next nonce on, with its first key: an LMS key tree (56 bytes; window
    ///         0..3), or a leanSPHINCS key given by its claim key (32 bytes: keccak256 of the 36-byte public key).
    /// @dev    Frame 4 of the migration transaction (see above). The possession claim also proves that whoever built
    ///         the transaction holds the new key, so a typo can never lock the account with a key nobody has. For LMS it
    ///         is the new tree's key 1023 at the claim verifier; for leanSPHINCS, the protocol verifier's claim of the
    ///         key (proof frame 1 then targets LEANSPHINCS_VERIFIER), which keeps the whole migration under the public
    ///         mempool's validation limit.
    function initialize(bytes calldata newPublicKey) external onlySelf {
        if (_s().scheme != SCHEME_NONE) revert NotInitializable();
        if (!isDisabledDelegation(_accountCode(), implementation)) revert NotEcdsaDisabled();
        uint64 base = _nextNonce();
        if (newPublicKey.length == 32) {
            bytes32 leanKey = bytes32(newPublicKey);
            _requireLeanPossession(leanKey);
            _installLean(leanKey, base);
            emit Initialized(leanKey, base);
            emit SchemeChanged(SCHEME_LEANSPHINCS, 0, base);
        } else {
            _checkNewTree(newPublicKey);
            _requirePossession(newPublicKey);
            _install(newPublicKey, base);
            emit Initialized(keccak256(newPublicKey), base);
            emit SchemeChanged(SCHEME_LMS, 0, base);
        }
    }

    /// @notice Delegate this account to other wallet code, keeping ECDSA off (EIP-7851 SETSELFDELEGATE). The protocol
    ///         writes it when the current frame ends; until then this code stays in charge.
    /// @dev    The new code must exist and must not be a delegation indicator (an account delegated to it could never
    ///         act again). Whether it is a working wallet for this account cannot be checked here: the software that
    ///         builds the transaction must make sure, for example by running it first.
    function changeDelegate(address newDelegate) external onlySelf {
        uint8 current = _s().scheme;
        if (current != SCHEME_LMS && current != SCHEME_LEANSPHINCS) revert UnknownScheme();
        bytes memory code = newDelegate.code;
        if (newDelegate == address(0) || code.length == 0 || isDelegationIndicator(code)) revert BadDelegate();
        emit DelegateChanging(newDelegate);
        _setSelfDelegate(newDelegate);
    }

    /// @notice Whether `code` is an ECDSA-disabled delegation (EIP-7851) to `delegate`: 0xef0101 || delegate.
    function isDisabledDelegation(bytes memory code, address delegate) public pure returns (bool) {
        if (code.length != 23 || bytes3(code) != 0xef0101) return false;
        address named;
        assembly {
            named := shr(96, mload(add(code, 35)))
        }
        return named == delegate;
    }

    /// @notice Whether `code` is any delegation indicator (EIP-7702 0xef0100 or EIP-7851 0xef0101).
    function isDelegationIndicator(bytes memory code) public pure returns (bool) {
        return code.length == 23 && bytes2(code) == 0xef01;
    }

    // ------------------------------------------------------------------ receiving ETH and tokens as the EOA did

    modifier onlyAccount() {
        if (_s().scheme == SCHEME_LOCKED) revert NotAnAccount(); // the implementation itself: it would be lost
        _;
    }

    receive() external payable virtual override onlyAccount {}

    fallback() external payable onlyAccount {}

    function onERC721Received(address, address, uint256, bytes calldata) external view onlyAccount returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata)
        external
        view
        onlyAccount
        returns (bytes4)
    {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        view
        onlyAccount
        returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }

    /// ERC-165: itself (0x01ffc9a7), ERC-721 receiver (0x150b7a02) and ERC-1155 receiver (0x4e2312e0).
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 || interfaceId == 0x150b7a02 || interfaceId == 0x4e2312e0;
    }

    /// The raw code this account holds (EXTCODECOPY of itself: a delegation indicator, not the code it runs).
    function _accountCode() internal view virtual returns (bytes memory);

    /// SETSELFDELEGATE(delegate) for this account.
    function _setSelfDelegate(address delegate) internal virtual;
}
