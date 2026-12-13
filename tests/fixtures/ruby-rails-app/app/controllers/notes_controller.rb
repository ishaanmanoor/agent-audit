class NotesController < AuthenticatedController
  def preview
    render html: "<p>#{params[:note]}</p>".html_safe
  end

  def rendered
    render html: helpers.sanitize(params[:note])
  end
end
