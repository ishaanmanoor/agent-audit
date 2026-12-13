class NotesController < AuthenticatedController
  def preview
    # Vulnerable: request content is marked as trusted HTML.
    render html: "<p>#{params[:note]}</p>".html_safe
  end

  def safe_preview
    render html: helpers.sanitize(params[:note])
  end
end
