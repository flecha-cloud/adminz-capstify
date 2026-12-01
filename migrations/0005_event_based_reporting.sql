-- Event timestamps let reports place refunds/cancellations in the week they occur.
ALTER TABLE orders ADD COLUMN refund_processed_at TEXT;
ALTER TABLE orders ADD COLUMN cancelled_at TEXT;

-- Backfill existing records with the best available historical timestamp.
UPDATE orders
SET refund_processed_at = COALESCE(updated_at, created_at, CURRENT_TIMESTAMP)
WHERE COALESCE(refund_amount, 0) > 0 AND refund_processed_at IS NULL;

UPDATE orders
SET cancelled_at = COALESCE(updated_at, created_at, CURRENT_TIMESTAMP)
WHERE LOWER(COALESCE(order_status, '')) = 'cancelled' AND cancelled_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_orders_refund_processed_at ON orders(refund_processed_at);
CREATE INDEX IF NOT EXISTS idx_orders_cancelled_at ON orders(cancelled_at);
