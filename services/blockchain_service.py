import json
import os
import time
from typing import Any, Dict, Optional

from flask import current_app
from web3 import Web3

from models import BlockchainRecord, Product, ProductJourney, db, utc_now
from services.security_service import compute_journey_event_hash, compute_product_record_hash


class BlockchainService:
    """Isolated service module for Ethereum-compatible / Hardhat blockchain interactions."""

    def _load_deployment(self) -> Optional[Dict[str, Any]]:
        dep_file = current_app.config.get("BLOCKCHAIN_DEPLOYMENT_FILE")
        if dep_file and os.path.exists(dep_file):
            try:
                with open(dep_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return None
        return None

    def _get_client(self):
        rpc_url = current_app.config.get("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545")
        w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 4}))
        deployment = self._load_deployment()
        contract_address = current_app.config.get("BLOCKCHAIN_CONTRACT_ADDRESS") or (
            deployment.get("address") if deployment else ""
        )
        abi = deployment.get("abi") if deployment else None
        return w3, contract_address, abi

    def get_network_status(self) -> Dict[str, Any]:
        """Return real-time connectivity and contract deployment status."""
        network_name = current_app.config.get("BLOCKCHAIN_NETWORK_NAME", "Hardhat Local Testnet")
        mode = current_app.config.get("BLOCKCHAIN_MODE", "hardhat_local")
        w3, contract_address, abi = self._get_client()

        status = {
            "mode": mode,
            "network_name": network_name,
            "rpc_url": current_app.config.get("BLOCKCHAIN_RPC_URL"),
            "connected": False,
            "contract_deployed": False,
            "contract_address": contract_address or None,
            "chain_id": None,
            "block_number": None,
            "error": None,
        }

        try:
            if not w3.is_connected():
                status["error"] = "Blockchain RPC node is not reachable."
                return status
            status["connected"] = True
            status["chain_id"] = int(w3.eth.chain_id)
            status["block_number"] = int(w3.eth.block_number)
            if contract_address and abi:
                code = w3.eth.get_code(Web3.to_checksum_address(contract_address))
                if code and code != b"\x00":
                    status["contract_deployed"] = True
                else:
                    status["error"] = "Contract bytecode not found at configured address."
            else:
                status["error"] = "Contract deployment artifact not found."
        except Exception as exc:
            status["error"] = str(exc)

        return status

    def _send_contract_tx(self, fn_call) -> Dict[str, Any]:
        w3, contract_address, _ = self._get_client()
        private_key = current_app.config.get("BLOCKCHAIN_PRIVATE_KEY", "").strip()
        if not private_key:
            raise RuntimeError("BLOCKCHAIN_PRIVATE_KEY is not configured.")

        account = w3.eth.account.from_key(private_key)
        nonce = w3.eth.get_transaction_count(account.address, "pending")
        chain_id = int(w3.eth.chain_id)

        tx = fn_call.build_transaction(
            {
                "from": account.address,
                "nonce": nonce,
                "chainId": chain_id,
                "gas": 400000,
                "gasPrice": w3.eth.gas_price,
            }
        )
        signed = w3.eth.account.sign_transaction(tx, private_key=private_key)
        raw_tx = getattr(signed, "raw_transaction", None) or getattr(signed, "rawTransaction", None)
        tx_hash_bytes = w3.eth.send_raw_transaction(raw_tx)
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash_bytes, timeout=20)
        if receipt.status != 1:
            raise RuntimeError("Blockchain transaction reverted.")

        return {
            "tx_hash": receipt.transactionHash.hex()
            if receipt.transactionHash.hex().startswith("0x")
            else f"0x{receipt.transactionHash.hex()}",
            "block_number": int(receipt.blockNumber),
            "contract_address": Web3.to_checksum_address(contract_address),
            "chain_id": chain_id,
        }

    def anchor_product_registration(self, product: Product) -> BlockchainRecord:
        """
        Attempt to anchor a product's SHA-256 registration hash on-chain.
        Never fabricates confirmation if node is offline or transaction fails.
        """
        existing_confirmed = BlockchainRecord.query.filter_by(
            entity_type="product_registration",
            entity_id=product.id,
            status="confirmed",
        ).first()
        if existing_confirmed:
            return existing_confirmed

        record = BlockchainRecord.query.filter_by(
            entity_type="product_registration",
            entity_id=product.id,
        ).first()

        if not record:
            record = BlockchainRecord(
                entity_type="product_registration",
                entity_id=product.id,
                product_id=product.id,
                record_hash=product.record_hash,
                network_name=current_app.config.get("BLOCKCHAIN_NETWORK_NAME", "Hardhat Local Testnet"),
                status="not_anchored",
            )
            db.session.add(record)
            db.session.flush()

        w3, contract_address, abi = self._get_client()
        try:
            if not w3.is_connected() or not contract_address or not abi:
                record.status = "not_anchored"
                record.error_message = "Local Hardhat blockchain node or deployed contract unavailable."
                db.session.flush()
                return record

            checksum_addr = Web3.to_checksum_address(contract_address)
            code = w3.eth.get_code(checksum_addr)
            if not code or code == b"\x00":
                record.status = "not_anchored"
                record.error_message = "Smart contract not deployed on active blockchain node."
                db.session.flush()
                return record

            contract = w3.eth.contract(address=checksum_addr, abi=abi)
            hash_bytes32 = bytes.fromhex(product.record_hash)
            ts = int(time.time())

            # Check if already registered on-chain (e.g., idempotent retry)
            on_chain_hash, on_chain_ts, _, exists = contract.functions.getProductRecord(
                product.product_uid
            ).call()
            if exists:
                if on_chain_hash.hex() == product.record_hash:
                    record.contract_address = checksum_addr
                    record.chain_id = int(w3.eth.chain_id)
                    record.status = "confirmed"
                    record.error_message = None
                    record.anchored_at = record.anchored_at or utc_now()
                    db.session.flush()
                    return record
                raise RuntimeError("Product UID already exists on-chain with a different hash.")

            res = self._send_contract_tx(
                contract.functions.registerProduct(product.product_uid, hash_bytes32, ts)
            )
            record.tx_hash = res["tx_hash"]
            record.block_number = res["block_number"]
            record.contract_address = res["contract_address"]
            record.chain_id = res["chain_id"]
            record.status = "confirmed"
            record.error_message = None
            record.anchored_at = utc_now()
        except Exception as exc:
            record.status = "failed"
            record.error_message = str(exc)[:500]

        db.session.flush()
        return record

    def anchor_journey_event(self, product: Product, event: ProductJourney) -> BlockchainRecord:
        """Attempt to anchor a journey event SHA-256 hash on-chain."""
        record = BlockchainRecord.query.filter_by(
            entity_type="journey_event",
            entity_id=event.id,
        ).first()

        if not record:
            record = BlockchainRecord(
                entity_type="journey_event",
                entity_id=event.id,
                product_id=product.id,
                record_hash=event.record_hash,
                network_name=current_app.config.get("BLOCKCHAIN_NETWORK_NAME", "Hardhat Local Testnet"),
                status="not_anchored",
            )
            db.session.add(record)
            db.session.flush()

        if record.status == "confirmed":
            return record

        w3, contract_address, abi = self._get_client()
        try:
            if not w3.is_connected() or not contract_address or not abi:
                record.status = "not_anchored"
                record.error_message = "Local Hardhat blockchain node or deployed contract unavailable."
                db.session.flush()
                return record

            checksum_addr = Web3.to_checksum_address(contract_address)
            code = w3.eth.get_code(checksum_addr)
            if not code or code == b"\x00":
                record.status = "not_anchored"
                record.error_message = "Smart contract not deployed on active blockchain node."
                db.session.flush()
                return record

            contract = w3.eth.contract(address=checksum_addr, abi=abi)
            hash_bytes32 = bytes.fromhex(event.record_hash)
            ts = int(event.event_timestamp.timestamp()) if event.event_timestamp else int(time.time())

            res = self._send_contract_tx(
                contract.functions.addJourneyEvent(product.product_uid, int(event.id), hash_bytes32, ts)
            )
            record.tx_hash = res["tx_hash"]
            record.block_number = res["block_number"]
            record.contract_address = res["contract_address"]
            record.chain_id = res["chain_id"]
            record.status = "confirmed"
            record.error_message = None
            record.anchored_at = utc_now()
        except Exception as exc:
            record.status = "failed"
            record.error_message = str(exc)[:500]

        db.session.flush()
        return record

    def verify_product_integrity(self, product: Product) -> Dict[str, Any]:
        """
        Recompute current product record hash from database fields and compare
        both against stored DB hash and confirmed on-chain smart contract record.
        """
        recomputed_hash = compute_product_record_hash(
            manufacturer_id=product.manufacturer_id,
            product_uid=product.product_uid,
            product_name=product.product_name,
            brand_name=product.brand_name,
            category=product.category,
            model_number=product.model_number,
            batch_number=product.batch_number,
            manufacturing_date_iso=product.manufacturing_date.isoformat(),
            manufacturing_location=product.manufacturing_location,
        )

        bc_record = BlockchainRecord.query.filter_by(
            entity_type="product_registration",
            entity_id=product.id,
        ).first()

        result = {
            "db_hash": product.record_hash,
            "recomputed_hash": recomputed_hash,
            "db_integrity_valid": recomputed_hash == product.record_hash,
            "tx_hash": bc_record.tx_hash if bc_record else None,
            "block_number": bc_record.block_number if bc_record else None,
            "contract_address": bc_record.contract_address if bc_record else None,
            "network_name": bc_record.network_name if bc_record else current_app.config.get("BLOCKCHAIN_NETWORK_NAME"),
            "anchored_status": bc_record.status if bc_record else "not_anchored",
            "on_chain_verified": False,
            "on_chain_hash": None,
            "status_label": "Not Anchored",
            "message": "Product hash has not been confirmed on the blockchain yet.",
        }

        if not result["db_integrity_valid"]:
            result["status_label"] = "Integrity Mismatch"
            result["message"] = "Local product record hash does not match current product attributes."
            return result

        if not bc_record or bc_record.status != "confirmed":
            if bc_record and bc_record.error_message:
                result["message"] = f"Blockchain anchor pending/unavailable: {bc_record.error_message}"
            return result

        w3, contract_address, abi = self._get_client()
        target_addr = bc_record.contract_address or contract_address
        if not w3.is_connected() or not target_addr or not abi:
            result["status_label"] = "Node Offline (Recorded Tx)"
            result["message"] = (
                "Transaction hash is recorded in database, but the local blockchain node is currently offline "
                "so live on-chain hash comparison could not be executed."
            )
            return result

        try:
            contract = w3.eth.contract(address=Web3.to_checksum_address(target_addr), abi=abi)
            on_chain_hash, on_chain_ts, recorded_by, exists = contract.functions.getProductRecord(
                product.product_uid
            ).call()
            if not exists:
                result["status_label"] = "Missing On-Chain"
                result["message"] = "Record was not found on the active blockchain contract state."
                return result

            on_chain_hex = on_chain_hash.hex()
            if on_chain_hex.startswith("0x"):
                on_chain_hex = on_chain_hex[2:]
            result["on_chain_hash"] = on_chain_hex
            if on_chain_hex == recomputed_hash:
                result["on_chain_verified"] = True
                result["status_label"] = "Verified On-Chain"
                result["message"] = "Recomputed product SHA-256 hash matches the immutable blockchain record."
            else:
                result["status_label"] = "Hash Mismatch"
                result["message"] = "Warning: Current database record hash does not match the on-chain hash."
        except Exception as exc:
            result["status_label"] = "Verification Error"
            result["message"] = f"Could not query smart contract: {exc}"

        return result

    def verify_journey_integrity(self, product: Product, event: ProductJourney) -> Dict[str, Any]:
        """Verify a journey event hash against database and smart contract."""
        recomputed = compute_journey_event_hash(
            product_uid=product.product_uid,
            stage=event.stage,
            organization_name=event.organization_name,
            location=event.location,
            event_timestamp_iso=event.event_timestamp.isoformat(),
            reference_number=event.reference_number,
            status=event.status,
            corrects_event_id=event.corrects_event_id,
        )
        bc_record = BlockchainRecord.query.filter_by(
            entity_type="journey_event",
            entity_id=event.id,
        ).first()

        out = {
            "event_id": event.id,
            "recomputed_hash": recomputed,
            "db_hash": event.record_hash,
            "db_valid": recomputed == event.record_hash,
            "tx_hash": bc_record.tx_hash if bc_record else None,
            "status": bc_record.status if bc_record else "not_anchored",
            "on_chain_verified": False,
        }

        if not out["db_valid"] or not bc_record or bc_record.status != "confirmed":
            return out

        w3, contract_address, abi = self._get_client()
        target_addr = bc_record.contract_address or contract_address
        if not w3.is_connected() or not target_addr or not abi:
            return out

        try:
            contract = w3.eth.contract(address=Web3.to_checksum_address(target_addr), abi=abi)
            on_chain_hash, _, _, exists = contract.functions.getJourneyRecord(
                product.product_uid, int(event.id)
            ).call()
            if exists:
                hex_val = on_chain_hash.hex().removeprefix("0x")
                out["on_chain_verified"] = hex_val == recomputed
        except Exception:
            pass

        return out


blockchain_service = BlockchainService()
