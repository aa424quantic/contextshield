import tseslint from 'typescript-eslint';
export default tseslint.config({ ignores: ['**/dist/**', '**/bin/**', '**/obj/**'] }, ...tseslint.configs.recommended, { rules: { '@typescript-eslint/no-explicit-any': 'error' } });
