// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract HealthcareConsentRecords {
    struct Consent {
        bool canAccess;
        bool canSubmit;
    }

    struct Record {
        uint256 id;
        address patient;
        address provider;
        bytes32 dataHash;
        string recordType;
        uint256 timestamp;
    }

    mapping(address => mapping(address => Consent)) public consents;
    mapping(address => mapping(address => uint256)) public nonces;
    mapping(uint256 => Record) public records;
    uint256 public recordCount;
    mapping(address => uint256[]) private patientRecordIds;

    event ConsentGranted(address indexed patient, address indexed provider, bool canAccess, bool canSubmit);
    event ConsentRevoked(address indexed patient, address indexed provider);

    event RecordSubmitted(
        uint256 indexed id,
        address indexed patient,
        address indexed provider,
        bytes32 dataHash,
        string recordType,
        uint256 timestamp
    );

    modifier onlyAuthorizedToSubmit(address patient) {
        Consent memory c = consents[patient][msg.sender];
        require(c.canSubmit, "No submit consent");
        _;
    }

    modifier onlyAuthorizedToView(address patient) {
        if (msg.sender != patient) {
            Consent memory c = consents[patient][msg.sender];
            require(c.canAccess, "No access consent");
        }
        _;
    }

    function hashRecord(string calldata recordPlaintext) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(recordPlaintext));
    }

    function grantConsent(address provider, bool canAccess, bool canSubmit) external {
        require(provider != address(0), "Zero provider");
        consents[msg.sender][provider] = Consent({canAccess: canAccess, canSubmit: canSubmit});
        emit ConsentGranted(msg.sender, provider, canAccess, canSubmit);
    }

    function revokeConsent(address provider) external {
        delete consents[msg.sender][provider];
        emit ConsentRevoked(msg.sender, provider);
    }

    function submitRecordHash(
        address patient,
        bytes32 dataHash,
        string calldata recordType,
        uint256 expectedNonce
    )
        public
        onlyAuthorizedToSubmit(patient)
        returns (uint256 id)
    {
        uint256 next = nonces[patient][msg.sender] + 1;
        require(expectedNonce == next, "Bad nonce");
        nonces[patient][msg.sender] = next;

        id = ++recordCount;
        records[id] = Record({
            id: id,
            patient: patient,
            provider: msg.sender,
            dataHash: dataHash,
            recordType: recordType,
            timestamp: block.timestamp
        });

        patientRecordIds[patient].push(id);

        emit RecordSubmitted(id, patient, msg.sender, dataHash, recordType, block.timestamp);
    }

    function submitRecordPlaintext(
        address patient,
        string calldata recordPlaintext,
        string calldata recordType,
        uint256 expectedNonce
    )
        external
        onlyAuthorizedToSubmit(patient)
        returns (uint256 id)
    {
        return submitRecordHash(patient, hashRecord(recordPlaintext), recordType, expectedNonce);
    }

    function getRecord(uint256 id) external view returns (Record memory) {
        require(id > 0 && id <= recordCount, "Bad id");
        Record memory r = records[id];
        _requireViewAccess(r.patient);
        return r;
    }

    function verifyRecord(uint256 id, string calldata recordPlaintext) external view returns (bool) {
        require(id > 0 && id <= recordCount, "Bad id");
        Record memory r = records[id];
        _requireViewAccess(r.patient);
        return hashRecord(recordPlaintext) == r.dataHash;
    }

    function getPatientRecordCount(address patient) external view returns (uint256) {
        _requireViewAccess(patient);
        return patientRecordIds[patient].length;
    }

    function getPatientRecordIdAt(address patient, uint256 index) external view returns (uint256) {
        _requireViewAccess(patient);
        require(index < patientRecordIds[patient].length, "Bad index");
        return patientRecordIds[patient][index];
    }

    function _requireViewAccess(address patient) internal view onlyAuthorizedToView(patient) {}
}
