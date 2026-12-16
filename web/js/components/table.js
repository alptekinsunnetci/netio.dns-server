// renderTable builds an HTML table. Values of plain `key` columns are
// HTML-escaped; `render` functions must escape their own output.
function renderTable(columns, rows, opts = {}) {
    if (!rows || rows.length === 0) {
        return '<div class="empty-state"><p>' + escHtml(opts.emptyText || t('common.noData')) + '</p></div>';
    }
    let html = '<div class="card table-wrapper"><table><thead><tr>';
    for (const col of columns) {
        html += `<th>${escHtml(col.label)}</th>`;
    }
    html += '</tr></thead><tbody>';
    for (const row of rows) {
        html += '<tr>';
        for (const col of columns) {
            const val = col.render ? col.render(row) : escHtml(row[col.key] ?? '');
            html += `<td>${val}</td>`;
        }
        html += '</tr>';
    }
    html += '</tbody></table></div>';
    return html;
}
