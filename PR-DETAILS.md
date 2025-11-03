## Summary

This PR introduces the notary-verifier smart contract, a decentralized notarization platform that combines on-chain protocols and oracle integration to provide reliable notary services. The contract manages claim verification, signature authentication, and document notarization with cryptographic proofs.

## Changes

### Smart Contract: notary-verifier

**Notary Management:**
- Register authorized notaries with reputation tracking
- Activate/deactivate notaries dynamically
- Track notary performance and total notarizations
- Reputation-based quality assurance

**Notarization Workflow:**
- Request document notarization with expiry dates
- Verify notarizations with signature authentication
- Reject invalid notarization requests
- Revoke notarizations with reason tracking
- Document ownership registration

**Claim System:**
- Create claims with type, data, and expiry
- Verify claims by authorized notaries
- Track claim verification status
- Expiry-based claim validation

**Signature Verification:**
- Hash-based signature verification
- Store signature verification records
- Track signer and verifier information
- Timestamp-based validation

**Status Tracking:**
- Four notarization states (pending, verified, rejected, revoked)
- Status transition validation
- Revocation record management
- Complete audit trail

## Technical Details

- **Language**: Clarity
- **Lines of Code**: 332
- **Contract Functions**: 9 public, 9 read-only, 4 private
- **Data Structures**: 6 maps for notarizations, claims, notaries, signatures, documents, and revocations
- **Status States**: 4 states (pending, verified, rejected, revoked)

## Testing

Contract passes Clarinet syntax validation with zero errors.

## Security Considerations

- Authorized notary system prevents unauthorized verifications
- Document hash uniqueness prevents duplicate notarizations
- Expiry validation ensures timely processing
- Revocation tracking provides accountability
- Reputation system incentivizes honest behavior
- Owner and notary separation enforces proper authorization
