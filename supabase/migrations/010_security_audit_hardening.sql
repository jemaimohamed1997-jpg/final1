-- ============================================================================
-- OLIVERPA / HUILERIE JEMAI ERP — MIGRATION 010: FULL SECURITY AUDIT HARDENING
-- Strictly additive & data-preserving migration (NO DROP TABLE, NO TRUNCATE,
-- NO DELETE of business rows). Execute in Supabase SQL Editor after 001-009.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. DROP ANY LEGACY PERMISSIVE POLICIES BY KNOWN NAMES
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "Accès total aux réceptions" ON public.olive_receptions;
DROP POLICY IF EXISTS "Accès total aux règlements" ON public.reception_payments;

-- ----------------------------------------------------------------------------
-- 2. TIGHTEN SELECT RLS POLICIES TO MODULE-SCOPED RBAC (LEAST PRIVILEGE)
--    Prevents unauthorized operators from querying confidential payroll,
--    expenses, audit logs, sales vouchers, purchases, or grignon sales via REST.
-- ----------------------------------------------------------------------------

-- 2A. Personnel & Payroll (employees strictly scoped to PERSONNEL or admin)
DROP POLICY IF EXISTS "employees_select_active" ON public.employees;
DROP POLICY IF EXISTS "employees_select_rbac" ON public.employees;
CREATE POLICY "employees_select_rbac" ON public.employees
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('PERSONNEL', 'view')
    );

DROP POLICY IF EXISTS "salary_advances_select_active" ON public.salary_advances;
DROP POLICY IF EXISTS "salary_advances_select_rbac" ON public.salary_advances;
CREATE POLICY "salary_advances_select_rbac" ON public.salary_advances
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('PERSONNEL', 'view')
        OR public.has_action_permission('FINANCES', 'view')
    );

DROP POLICY IF EXISTS "salary_payments_select_active" ON public.salary_payments;
DROP POLICY IF EXISTS "salary_payments_select_rbac" ON public.salary_payments;
CREATE POLICY "salary_payments_select_rbac" ON public.salary_payments
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('PERSONNEL', 'view')
        OR public.has_action_permission('FINANCES', 'view')
    );

-- 2B. Expenses (strictly scoped to FINANCES or admin)
DROP POLICY IF EXISTS "expenses_select_active" ON public.expenses;
DROP POLICY IF EXISTS "expenses_select_rbac" ON public.expenses;
CREATE POLICY "expenses_select_rbac" ON public.expenses
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('FINANCES', 'view')
    );

-- 2C. Purchases & Supplier Payments (PURCHASES or FINANCES or admin)
DROP POLICY IF EXISTS "purchases_select_active" ON public.purchases;
DROP POLICY IF EXISTS "purchases_select_rbac" ON public.purchases;
CREATE POLICY "purchases_select_rbac" ON public.purchases
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('PURCHASES', 'view')
        OR public.has_action_permission('FINANCES', 'view')
    );

DROP POLICY IF EXISTS "purchase_payments_select_active" ON public.purchase_payments;
DROP POLICY IF EXISTS "purchase_payments_select_rbac" ON public.purchase_payments;
CREATE POLICY "purchase_payments_select_rbac" ON public.purchase_payments
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('PURCHASES', 'view')
        OR public.has_action_permission('FINANCES', 'view')
    );

-- 2D. Sales Vouchers & Sales Voucher Payments (BON_VENTE or FINANCES or admin)
DROP POLICY IF EXISTS "sales_vouchers_select_active" ON public.sales_vouchers;
DROP POLICY IF EXISTS "sales_vouchers_select_rbac" ON public.sales_vouchers;
CREATE POLICY "sales_vouchers_select_rbac" ON public.sales_vouchers
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('BON_VENTE', 'view')
        OR public.has_action_permission('FINANCES', 'view')
    );

DROP POLICY IF EXISTS "sales_vouchers_insert_perm" ON public.sales_vouchers;
CREATE POLICY "sales_vouchers_insert_perm" ON public.sales_vouchers
    FOR INSERT TO authenticated
    WITH CHECK (
        public.is_admin()
        OR public.has_action_permission('BON_VENTE', 'create')
    );

DROP POLICY IF EXISTS "sales_voucher_payments_select_active" ON public.sales_voucher_payments;
DROP POLICY IF EXISTS "sales_voucher_payments_select_rbac" ON public.sales_voucher_payments;
CREATE POLICY "sales_voucher_payments_select_rbac" ON public.sales_voucher_payments
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('BON_VENTE', 'view')
        OR public.has_action_permission('FINANCES', 'view')
    );

-- 2E. Grignons Sales (GRIGNONS or FINANCES or admin)
DROP POLICY IF EXISTS "grignons_select_active" ON public.grignon_sales;
DROP POLICY IF EXISTS "grignons_select_rbac" ON public.grignon_sales;
CREATE POLICY "grignons_select_rbac" ON public.grignon_sales
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('GRIGNONS', 'view')
        OR public.has_action_permission('FINANCES', 'view')
    );

-- 2F. Olive Receptions, Reception Payments & Production Batches
DROP POLICY IF EXISTS "receptions_select_active" ON public.olive_receptions;
DROP POLICY IF EXISTS "receptions_select_rbac" ON public.olive_receptions;
CREATE POLICY "receptions_select_rbac" ON public.olive_receptions
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('RECEPTIONS', 'view')
        OR public.has_action_permission('PRODUCTION', 'view')
        OR public.has_action_permission('FINANCES', 'view')
        OR public.has_action_permission('CUSTOMER_HISTORY', 'view')
        OR public.has_action_permission('CLIENTS', 'view')
    );

DROP POLICY IF EXISTS "reception_payments_select_active" ON public.reception_payments;
DROP POLICY IF EXISTS "reception_payments_select_rbac" ON public.reception_payments;
CREATE POLICY "reception_payments_select_rbac" ON public.reception_payments
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('RECEPTIONS', 'view')
        OR public.has_action_permission('PRODUCTION', 'view')
        OR public.has_action_permission('FINANCES', 'view')
        OR public.has_action_permission('CUSTOMER_HISTORY', 'view')
        OR public.has_action_permission('CLIENTS', 'view')
    );

DROP POLICY IF EXISTS "production_select_active" ON public.production_batches;
DROP POLICY IF EXISTS "production_select_rbac" ON public.production_batches;
CREATE POLICY "production_select_rbac" ON public.production_batches
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('PRODUCTION', 'view')
        OR public.has_action_permission('RECEPTIONS', 'view')
        OR public.has_action_permission('FINANCES', 'view')
        OR public.has_action_permission('CUSTOMER_HISTORY', 'view')
        OR public.has_action_permission('CLIENTS', 'view')
    );

-- 2G. Audit Logs & Modification History
DROP POLICY IF EXISTS "audit_logs_select_active" ON public.audit_logs;
DROP POLICY IF EXISTS "audit_logs_select_rbac" ON public.audit_logs;
CREATE POLICY "audit_logs_select_rbac" ON public.audit_logs
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('SETTINGS', 'view')
        OR public.has_action_permission('SETTINGS', 'admin')
        OR public.has_action_permission('CUVES', 'view')
    );

DROP POLICY IF EXISTS "mod_history_select_active" ON public.receipt_modification_history;
DROP POLICY IF EXISTS "mod_history_select_rbac" ON public.receipt_modification_history;
CREATE POLICY "mod_history_select_rbac" ON public.receipt_modification_history
    FOR SELECT TO authenticated
    USING (
        public.is_admin()
        OR public.has_action_permission('CUVES', 'view')
        OR public.has_action_permission('RECEPTIONS', 'view')
        OR public.has_action_permission('PRODUCTION', 'view')
    );

-- 2H. App Settings & Storage Bucket Hardening
DROP POLICY IF EXISTS "settings_admin_update" ON public.app_settings;
CREATE POLICY "settings_admin_update" ON public.app_settings
    FOR UPDATE TO authenticated
    USING (public.is_admin() OR public.has_action_permission('SETTINGS', 'edit'))
    WITH CHECK (public.is_admin() OR public.has_action_permission('SETTINGS', 'edit'));

UPDATE storage.buckets
SET file_size_limit = 3145728,
    allowed_mime_types = ARRAY['image/png', 'image/jpeg', 'image/webp']
WHERE id = 'huilerie-assets';

DROP POLICY IF EXISTS "huilerie_assets_admin_insert" ON storage.objects;
CREATE POLICY "huilerie_assets_admin_insert" ON storage.objects
    FOR INSERT TO authenticated
    WITH CHECK (
        bucket_id = 'huilerie-assets'
        AND (public.is_admin() OR public.has_action_permission('SETTINGS', 'edit'))
    );

DROP POLICY IF EXISTS "huilerie_assets_admin_update" ON storage.objects;
CREATE POLICY "huilerie_assets_admin_update" ON storage.objects
    FOR UPDATE TO authenticated
    USING (
        bucket_id = 'huilerie-assets'
        AND (public.is_admin() OR public.has_action_permission('SETTINGS', 'edit'))
    )
    WITH CHECK (
        bucket_id = 'huilerie-assets'
        AND (public.is_admin() OR public.has_action_permission('SETTINGS', 'edit'))
    );

-- ----------------------------------------------------------------------------
-- 3. IMMUTABILITY & INTEGRITY TRIGGERS (PREVENT LOG TAMPERING & NEGATIVE VALUES)
-- ----------------------------------------------------------------------------

-- 3A. Audit logs append-only immutability
CREATE OR REPLACE FUNCTION public.fn_guard_audit_logs_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF auth.uid() IS NOT NULL THEN
        RAISE EXCEPTION 'Les journaux d''audit sont strictement immuables et ne peuvent être ni modifiés ni supprimés.';
    END IF;
    RETURN COALESCE(NEW, OLD);
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON public.audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION public.fn_guard_audit_logs_immutable();

-- 3B. Modification history append-only immutability
CREATE OR REPLACE FUNCTION public.fn_guard_mod_history_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF auth.uid() IS NOT NULL THEN
        RAISE EXCEPTION 'L''historique des modifications est strictement immuable.';
    END IF;
    RETURN COALESCE(NEW, OLD);
END;
$$;

DROP TRIGGER IF EXISTS trg_mod_history_immutable ON public.receipt_modification_history;
CREATE TRIGGER trg_mod_history_immutable
    BEFORE UPDATE OR DELETE ON public.receipt_modification_history
    FOR EACH ROW
    EXECUTE FUNCTION public.fn_guard_mod_history_immutable();

-- 3C. Grignon sales bounds
CREATE OR REPLACE FUNCTION public.fn_guard_grignon_sales_financial()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NEW.gross_weight_kg < 0 OR NEW.tare_weight_kg < 0 OR NEW.net_weight_kg <= 0 THEN
        RAISE EXCEPTION 'Les poids de vente grignons sont invalides.';
    END IF;
    IF NEW.unit_price_tnd < 0 OR NEW.total_price_tnd < 0 THEN
        RAISE EXCEPTION 'Les montants d''une vente de grignons ne peuvent pas être négatifs.';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_grignon_sales_financial_guard ON public.grignon_sales;
CREATE TRIGGER trg_grignon_sales_financial_guard
    BEFORE INSERT OR UPDATE ON public.grignon_sales
    FOR EACH ROW
    EXECUTE FUNCTION public.fn_guard_grignon_sales_financial();

-- 3D. Expenses positive amount check
CREATE OR REPLACE FUNCTION public.fn_guard_expenses_financial()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NEW.amount_tnd IS NULL OR NEW.amount_tnd <= 0 THEN
        RAISE EXCEPTION 'Le montant d''une dépense doit être strictement positif.';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_expenses_financial_guard ON public.expenses;
CREATE TRIGGER trg_expenses_financial_guard
    BEFORE INSERT OR UPDATE ON public.expenses
    FOR EACH ROW
    EXECUTE FUNCTION public.fn_guard_expenses_financial();

-- 3E. Employees non-negative salary check
CREATE OR REPLACE FUNCTION public.fn_guard_employees_salary()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NEW.base_salary_tnd IS NULL OR NEW.base_salary_tnd < 0 THEN
        RAISE EXCEPTION 'Le salaire de base ne peut pas être négatif.';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_employees_salary_guard ON public.employees;
CREATE TRIGGER trg_employees_salary_guard
    BEFORE INSERT OR UPDATE ON public.employees
    FOR EACH ROW
    EXECUTE FUNCTION public.fn_guard_employees_salary();

-- 3F. Tanks capacity & label check
CREATE OR REPLACE FUNCTION public.fn_guard_tanks_validity()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NEW.capacity IS NULL OR NEW.capacity <= 0 THEN
        RAISE EXCEPTION 'La capacité d''une cuve doit être strictement supérieure à zéro.';
    END IF;
    IF NULLIF(TRIM(COALESCE(NEW.code, '')), '') IS NULL
       OR NULLIF(TRIM(COALESCE(NEW.name, '')), '') IS NULL THEN
        RAISE EXCEPTION 'Le code et le nom de la cuve sont obligatoires.';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_tanks_validity_guard ON public.tanks;
CREATE TRIGGER trg_tanks_validity_guard
    BEFORE INSERT OR UPDATE ON public.tanks
    FOR EACH ROW
    EXECUTE FUNCTION public.fn_guard_tanks_validity();

-- ----------------------------------------------------------------------------
-- 4. RE-ASSERT ZERO ANON ACCESS & STRICT FUNCTION EXECUTE PRIVILEGES
-- ----------------------------------------------------------------------------
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon;

REVOKE ALL ON FUNCTION public.get_next_bon_number(TEXT, INT) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.mark_sales_voucher_paid(TEXT) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.record_sales_voucher_payment(TEXT, NUMERIC, TEXT, TEXT, DATE, TEXT) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.record_purchase_payment(TEXT, NUMERIC, TEXT, TEXT, DATE, TEXT) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.update_production_batch_oil(TEXT, TEXT, NUMERIC, TEXT) FROM PUBLIC, anon;

GRANT EXECUTE ON FUNCTION public.get_next_bon_number(TEXT, INT) TO authenticated;
GRANT EXECUTE ON FUNCTION public.mark_sales_voucher_paid(TEXT) TO authenticated;
GRANT EXECUTE ON FUNCTION public.record_sales_voucher_payment(TEXT, NUMERIC, TEXT, TEXT, DATE, TEXT) TO authenticated;
GRANT EXECUTE ON FUNCTION public.record_purchase_payment(TEXT, NUMERIC, TEXT, TEXT, DATE, TEXT) TO authenticated;
GRANT EXECUTE ON FUNCTION public.update_production_batch_oil(TEXT, TEXT, NUMERIC, TEXT) TO authenticated;
