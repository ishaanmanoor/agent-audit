class ImportsController < AuthenticatedController
  def create
    # Vulnerable: Marshal can construct objects from attacker-controlled input.
    preferences = Marshal.load(Base64.decode64(params[:state]))
    render json: preferences
  end

  def safe_create
    # Safe twin: JSON is data-only; production code validates the parsed shape.
    preferences = JSON.parse(params[:state])
    render json: preferences
  end
end
