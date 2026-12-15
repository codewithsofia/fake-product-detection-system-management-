// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title ProductSureRegistry
 * @notice Stores immutable cryptographic SHA-256 hashes for product registrations
 *         and supply-chain journey events on an Ethereum-compatible network.
 */
contract ProductSureRegistry {
    address public owner;

    struct ProductRecord {
        bytes32 recordHash;
        uint256 timestamp;
        address recordedBy;
        bool exists;
    }

    struct JourneyRecord {
        bytes32 eventHash;
        uint256 timestamp;
        address recordedBy;
        bool exists;
    }

    // keccak256(bytes(productUid)) => ProductRecord
    mapping(bytes32 => ProductRecord) private productRecords;

    // keccak256(bytes(productUid)) => eventId => JourneyRecord
    mapping(bytes32 => mapping(uint256 => JourneyRecord)) private journeyRecords;

    event ProductRegistered(
        string indexed productUidIndexed,
        string productUid,
        bytes32 recordHash,
        uint256 timestamp,
        address indexed recordedBy
    );

    event JourneyEventRecorded(
        string indexed productUidIndexed,
        string productUid,
        uint256 indexed eventId,
        bytes32 eventHash,
        uint256 timestamp,
        address indexed recordedBy
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "ProductSureRegistry: caller is not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function registerProduct(
        string calldata productUid,
        bytes32 recordHash,
        uint256 timestamp
    ) external onlyOwner {
        bytes32 key = keccak256(bytes(productUid));
        require(!productRecords[key].exists, "Product already registered on-chain");
        require(recordHash != bytes32(0), "Invalid record hash");

        productRecords[key] = ProductRecord({
            recordHash: recordHash,
            timestamp: timestamp,
            recordedBy: msg.sender,
            exists: true
        });

        emit ProductRegistered(productUid, productUid, recordHash, timestamp, msg.sender);
    }

    function addJourneyEvent(
        string calldata productUid,
        uint256 eventId,
        bytes32 eventHash,
        uint256 timestamp
    ) external onlyOwner {
        bytes32 key = keccak256(bytes(productUid));
        require(!journeyRecords[key][eventId].exists, "Journey event already recorded on-chain");
        require(eventHash != bytes32(0), "Invalid event hash");

        journeyRecords[key][eventId] = JourneyRecord({
            eventHash: eventHash,
            timestamp: timestamp,
            recordedBy: msg.sender,
            exists: true
        });

        emit JourneyEventRecorded(productUid, productUid, eventId, eventHash, timestamp, msg.sender);
    }

    function getProductRecord(
        string calldata productUid
    ) external view returns (bytes32 recordHash, uint256 timestamp, address recordedBy, bool exists) {
        bytes32 key = keccak256(bytes(productUid));
        ProductRecord memory rec = productRecords[key];
        return (rec.recordHash, rec.timestamp, rec.recordedBy, rec.exists);
    }

    function getJourneyRecord(
        string calldata productUid,
        uint256 eventId
    ) external view returns (bytes32 eventHash, uint256 timestamp, address recordedBy, bool exists) {
        bytes32 key = keccak256(bytes(productUid));
        JourneyRecord memory rec = journeyRecords[key][eventId];
        return (rec.eventHash, rec.timestamp, rec.recordedBy, rec.exists);
    }
}
