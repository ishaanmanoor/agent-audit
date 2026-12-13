from rest_framework import mixins, permissions, serializers, viewsets

from .models import Appointment, Profile, VisitNote


class VisitNoteSerializer(serializers.ModelSerializer):
    class Meta:
        model = VisitNote
        fields = ["id", "patient", "body", "created_at"]
        read_only_fields = ["created_at"]


class AppointmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Appointment
        fields = ["id", "starts_at", "reason"]


class ProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = Profile
        fields = "__all__"


class VisitNoteViewSet(viewsets.ModelViewSet):
    serializer_class = VisitNoteSerializer
    permission_classes = [permissions.AllowAny]
    queryset = VisitNote.objects.all()

    def perform_create(self, serializer):
        serializer.save(author=self.request.user)


class AppointmentViewSet(viewsets.ModelViewSet):
    serializer_class = AppointmentSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        return Appointment.objects.filter(patient=self.request.user)

    def perform_create(self, serializer):
        serializer.save(patient=self.request.user)


class ProfileViewSet(mixins.RetrieveModelMixin, mixins.UpdateModelMixin, viewsets.GenericViewSet):
    serializer_class = ProfileSerializer

    def get_object(self):
        return Profile.objects.get(user=self.request.user)
