// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.21;

import { Test } from "forge-std/Test.sol";
import { BoringVault } from "src/base/BoringVault.sol";

contract BoringVaultPermitDomainTest is Test {

    BoringVault vault;

    uint256 constant OWNER_PRIVATE_KEY = 0xA11CE;
    address permitOwner;
    address spender = address(0xBEEF);

    bytes32 constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    function setUp() public {
        permitOwner = vm.addr(OWNER_PRIVATE_KEY);

        vault = new BoringVault(address(this), "PAXGy", "PAXGY", 18);
    }

    // Test 1: The name changes, but the domain separator stays the same.
    function testRenameDoesNotUpdateDomainSeparator() public {
        bytes32 oldSeparator = vault.DOMAIN_SEPARATOR();

        vault.setNameAndSymbol("PAXGy Vault", "PAXGY");

        assertEq(vault.name(), "PAXGy Vault");
        assertEq(vault.DOMAIN_SEPARATOR(), oldSeparator);

        bytes32 expectedNewSeparator = _computeDomainSeparator("PAXGy Vault");

        assertNotEq(vault.DOMAIN_SEPARATOR(), expectedNewSeparator);
    }

    // Test 2: A signature using the new name fails.
    function testPermitUsingNewNameReverts() public {
        vault.setNameAndSymbol("PAXGy Vault", "PAXGY");

        uint256 value = 100 ether;
        uint256 deadline = block.timestamp + 1 days;

        bytes32 newDomain = _computeDomainSeparator("PAXGy Vault");

        bytes32 structHash = keccak256(abi.encode(PERMIT_TYPEHASH, permitOwner, spender, value, uint256(0), deadline));

        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", newDomain, structHash));

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_PRIVATE_KEY, digest);

        vm.expectRevert(abi.encodeWithSignature("Error(string)", "INVALID_SIGNER"));

        vault.permit(permitOwner, spender, value, deadline, v, r, s);
    }

    // Test 3: A signature using the original name still works.
    function testPermitUsingOriginalNameStillWorks() public {
        vault.setNameAndSymbol("PAXGy Vault", "PAXGY");

        uint256 value = 100 ether;
        uint256 deadline = block.timestamp + 1 days;

        bytes32 oldDomain = vault.DOMAIN_SEPARATOR();

        bytes32 structHash = keccak256(abi.encode(PERMIT_TYPEHASH, permitOwner, spender, value, uint256(0), deadline));

        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", oldDomain, structHash));

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_PRIVATE_KEY, digest);

        vault.permit(permitOwner, spender, value, deadline, v, r, s);

        assertEq(vault.allowance(permitOwner, spender), value);
    }

    function _computeDomainSeparator(string memory tokenName) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH, keccak256(bytes(tokenName)), keccak256(bytes("1")), block.chainid, address(vault)
            )
        );
    }

}
