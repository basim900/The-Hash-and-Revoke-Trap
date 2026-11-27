// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract RevocationRegistry {
    address public immutable owner;
    mapping(bytes32 => bool) public isRevoked;
    event TokenRevoked(bytes32 indexed fingerprint);

    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "Not owner"); _; }

    function revokeToken(bytes32 fingerprint) external onlyOwner {
        require(!isRevoked[fingerprint], "Already revoked");
        isRevoked[fingerprint] = true;
        emit TokenRevoked(fingerprint);
    }
}
