// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title QRRegistry
 * @notice Decentralized registry for businesses to publish official payment/URL QR
 *         payload hashes on-chain so scanner apps can verify authenticity and prevent
 *         QR-code phishing (quishing).
 */
contract QRRegistry {
    enum QRStatus {
        Unregistered,
        Verified,
        Revoked,
        Flagged
    }

    struct Business {
        string name;
        string domain;
        address wallet;
        bool isRegistered;
        uint256 registeredAt;
    }

    struct QREntry {
        bytes32 payloadHash;
        string label;
        string category; // "payment" | "url" | "document"
        address business;
        uint256 registeredAt;
        uint256 revokedAt;
        uint256 reportCount;
        QRStatus status;
    }

    mapping(address => Business) public businesses;
    mapping(bytes32 => QREntry) public qrRecords;
    bytes32[] public allHashes;

    event BusinessRegistered(address indexed wallet, string name, string domain, uint256 timestamp);
    event QRRegistered(bytes32 indexed payloadHash, address indexed business, string label, string category, uint256 timestamp);
    event QRRevoked(bytes32 indexed payloadHash, address indexed business, uint256 timestamp);
    event QRReported(bytes32 indexed payloadHash, address indexed reporter, uint256 totalReports, uint256 timestamp);

    modifier onlyRegisteredBusiness() {
        require(businesses[msg.sender].isRegistered, "Caller is not a registered business");
        _;
    }

    /**
     * @notice Register caller address as a verified business entity.
     */
    function registerBusiness(string calldata name, string calldata domain) external {
        require(bytes(name).length > 0, "Business name required");
        require(bytes(domain).length > 0, "Domain required");
        require(!businesses[msg.sender].isRegistered, "Business already registered");

        businesses[msg.sender] = Business({
            name: name,
            domain: domain,
            wallet: msg.sender,
            isRegistered: true,
            registeredAt: block.timestamp
        });

        emit BusinessRegistered(msg.sender, name, domain, block.timestamp);
    }

    /**
     * @notice Register the SHA-256 / Keccak-256 hash of an official QR code payload.
     */
    function registerQR(
        bytes32 payloadHash,
        string calldata label,
        string calldata category
    ) external onlyRegisteredBusiness {
        require(payloadHash != bytes32(0), "Invalid payload hash");
        require(qrRecords[payloadHash].status == QRStatus.Unregistered, "QR hash already exists");

        qrRecords[payloadHash] = QREntry({
            payloadHash: payloadHash,
            label: label,
            category: category,
            business: msg.sender,
            registeredAt: block.timestamp,
            revokedAt: 0,
            reportCount: 0,
            status: QRStatus.Verified
        });

        allHashes.push(payloadHash);
        emit QRRegistered(payloadHash, msg.sender, label, category, block.timestamp);
    }

    /**
     * @notice Revoke a previously registered QR hash (e.g., compromised poster or rotated URL).
     */
    function revokeQR(bytes32 payloadHash) external onlyRegisteredBusiness {
        QREntry storage entry = qrRecords[payloadHash];
        require(entry.status == QRStatus.Verified, "QR is not currently verified");
        require(entry.business == msg.sender, "Only the owning business can revoke");

        entry.status = QRStatus.Revoked;
        entry.revokedAt = block.timestamp;

        emit QRRevoked(payloadHash, msg.sender, block.timestamp);
    }

    /**
     * @notice Community reporting for suspicious/malicious QR codes.
     */
    function reportQR(bytes32 payloadHash) external {
        QREntry storage entry = qrRecords[payloadHash];
        entry.reportCount += 1;
        if (entry.status == QRStatus.Unregistered && entry.reportCount >= 3) {
            entry.payloadHash = payloadHash;
            entry.status = QRStatus.Flagged;
        }
        emit QRReported(payloadHash, msg.sender, entry.reportCount, block.timestamp);
    }

    /**
     * @notice Verify any QR payload hash before opening its link or initiating payment.
     */
    function verifyQR(bytes32 payloadHash)
        external
        view
        returns (
            QRStatus status,
            string memory businessName,
            string memory domain,
            string memory label,
            string memory category,
            uint256 registeredAt,
            uint256 reportCount
        )
    {
        QREntry memory entry = qrRecords[payloadHash];
        Business memory biz = businesses[entry.business];
        return (
            entry.status,
            biz.name,
            biz.domain,
            entry.label,
            entry.category,
            entry.registeredAt,
            entry.reportCount
        );
    }

    function totalRegisteredQRs() external view returns (uint256) {
        return allHashes.length;
    }
}
