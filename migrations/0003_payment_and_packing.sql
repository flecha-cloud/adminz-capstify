-- CAPSTIFY ADMIN Z: payment method and one-time stock deduction marker
-- Apply after 0002_operational_schema.sql.

ALTER TABLE orders ADD COLUMN payment_method TEXT NOT NULL DEFAULT 'non_cod';
ALTER TABLE orders ADD COLUMN stock_deducted INTEGER NOT NULL DEFAULT 0;

-- Preserve the real stock state from older APK/backend versions. An order is
-- considered currently deducted only when its outbound movements exceed its
-- returned movements. This avoids marking previously cancelled orders as deducted.
UPDATE orders
SET stock_deducted = CASE WHEN EXISTS (
  SELECT 1
  FROM stock_movements sm
  WHERE sm.reference = orders.order_number
  GROUP BY sm.reference
  HAVING SUM(CASE WHEN sm.movement_type = 'out' THEN sm.quantity ELSE -sm.quantity END) > 0
) THEN 1 ELSE 0 END;
